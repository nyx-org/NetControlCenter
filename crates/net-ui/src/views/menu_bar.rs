//! Alt-key toggled native menu bar, global shortcuts, profile import/export, and help modal.

use super::{logs_view, Cx};
use crate::model::LinkState;
use crate::state::{RoutingEngineDraft, SparklineStyle};
use crate::theme::{self, BORDER, CANVAS, CYAN, GREEN, RED, SURFACE, TEXT, TEXT_DIM, TEXT_FAINT};
use eframe::egui::{self, vec2, Align2, Frame, Key, KeyboardShortcut, Margin, Modifiers, RichText, Stroke};
use shared_proto::message::Request;
use shared_proto::policy::{EngineRoutingMode, LoadBalanceStrategy, MultiWanConfig, PolicySet, UpstreamConfig};
use shared_proto::telemetry::ConnState;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const REFRESH_RATES: [(u32, &str); 4] = [
    (100, "100 ms (10 Hz)"),
    (250, "250 ms (4 Hz - Default)"),
    (500, "500 ms (2 Hz)"),
    (1000, "1000 ms (1 Hz - Eco)"),
];

const UI_SCALES: [(f32, &str); 3] = [
    (0.90, "90% (Compact)"),
    (1.00, "100% (Standard)"),
    (1.15, "115% (Comfortable)"),
];

enum MenuAction {
    ExportProfile,
    ImportProfile,
    ResetDefaults,
    ExitUi,
    ToggleTunnel,
    SetRoutingMode(EngineRoutingMode),
    ApplyPendingEngine,
    FlushRoutes,
    SetTelemetryInterval(u32),
    ExportFilteredLogs,
    DumpFlightRecorder,
    ClearLogs,
}

fn documents_dir() -> PathBuf {
    std::env::var("USERPROFILE")
        .ok()
        .map(|p| PathBuf::from(p).join("Documents"))
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn handle_shortcuts(ctx: &egui::Context, cx: &mut Cx) {
    let (alt, other_mod, focused, other_activity) = ctx.input(|i| {
        let alt = i.modifiers.alt;
        let other_mod = i.modifiers.ctrl || i.modifiers.shift || i.modifiers.command;
        let focused = i.viewport().focused.unwrap_or(true);
        let other_activity = i.events.iter().any(|ev| {
            matches!(
                ev,
                egui::Event::Key { pressed: true, .. }
                    | egui::Event::PointerButton { pressed: true, .. }
                    | egui::Event::WindowFocused(false)
            )
        });
        (alt, other_mod, focused, other_activity)
    });

    if !focused {
        cx.st.alt_down = false;
        cx.st.alt_used_with_other_key = false;
    } else if alt {
        if !cx.st.alt_down {
            cx.st.alt_down = true;
            cx.st.alt_used_with_other_key = other_mod || other_activity;
        } else if other_mod || other_activity {
            cx.st.alt_used_with_other_key = true;
        }
    } else if cx.st.alt_down {
        if !cx.st.alt_used_with_other_key {
            cx.st.menu_bar_open = !cx.st.menu_bar_open;
        }
        cx.st.alt_down = false;
        cx.st.alt_used_with_other_key = false;
    }

    if ctx.wants_keyboard_input() {
        return;
    }

    let toggle_tunnel = ctx.input_mut(|i| {
        i.consume_shortcut(&KeyboardShortcut::new(Modifiers::CTRL | Modifiers::SHIFT, Key::C))
    });
    if toggle_tunnel {
        trigger_tunnel_toggle(cx);
    }

    let flush_routes = ctx.input_mut(|i| {
        i.consume_shortcut(&KeyboardShortcut::new(Modifiers::CTRL | Modifiers::SHIFT, Key::F))
    });
    if flush_routes {
        cx.tp.send(Request::FlushRoutes);
        cx.st.flash("emergency flush requested (Ctrl+Shift+F)");
    }
}

fn trigger_tunnel_toggle(cx: &mut Cx) {
    let link_up = cx.model.link == LinkState::Up;
    let now = Instant::now();
    let lock_active = cx.st.toggle_lock_until.is_some_and(|t| now < t);
    if !link_up || lock_active || cx.model.state.is_transitioning() {
        return;
    }
    match cx.model.state.toggle_target() {
        Some(ConnState::Connecting) => {
            cx.tp.send(Request::Connect);
            cx.st.toggle_lock_until = Some(now + Duration::from_millis(2500));
            cx.st.flash("connecting data plane...");
        }
        Some(ConnState::Disconnecting) => {
            cx.tp.send(Request::Disconnect);
            cx.st.toggle_lock_until = Some(now + Duration::from_millis(2500));
            cx.st.flash("disconnecting data plane...");
        }
        _ => {}
    }
}

pub fn show(ctx: &egui::Context, cx: &mut Cx) {
    if !cx.st.menu_bar_open {
        return;
    }

    let mut action: Option<MenuAction> = None;
    let conn_state = cx.model.state;
    let link_up = cx.model.link == LinkState::Up;
    let cur_mode = cx.model.policy.routing_mode;
    let routing_dirty = cx.st.routing.dirty;

    egui::TopBottomPanel::top("ncc_menu_bar")
        .exact_height(24.0)
        .resizable(false)
        .frame(
            Frame::none()
                .fill(SURFACE)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .inner_margin(Margin::symmetric(8.0, 2.0)),
        )
        .show(ctx, |ui| {
            egui::menu::bar(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.button("Export Config Profile (.json)").clicked() {
                        action = Some(MenuAction::ExportProfile);
                        ui.close_menu();
                    }
                    if ui.button("Import Config Profile (.json)").clicked() {
                        action = Some(MenuAction::ImportProfile);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("Reset All Settings to Defaults").clicked() {
                        action = Some(MenuAction::ResetDefaults);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("Exit UI (Keep Background Service Running)").clicked() {
                        action = Some(MenuAction::ExitUi);
                        ui.close_menu();
                    }
                });

                ui.menu_button("Engine", |ui| {
                    let toggle_lbl = match conn_state {
                        ConnState::Connected => "Disconnect Master Tunnel (Ctrl+Shift+C)",
                        ConnState::Disconnected => "Connect Master Tunnel (Ctrl+Shift+C)",
                        ConnState::Connecting => "Connecting Tunnel…",
                        ConnState::Disconnecting => "Disconnecting Tunnel…",
                    };
                    let can_toggle = link_up && !conn_state.is_transitioning();
                    if ui.add_enabled(can_toggle, egui::Button::new(toggle_lbl)).clicked() {
                        action = Some(MenuAction::ToggleTunnel);
                        ui.close_menu();
                    }

                    ui.menu_button("Routing Mode", |ui| {
                        let mut selected = cur_mode;
                        for m in EngineRoutingMode::ALL {
                            if ui.radio_value(&mut selected, m, m.label()).clicked() {
                                action = Some(MenuAction::SetRoutingMode(m));
                                ui.close_menu();
                            }
                        }
                    });

                    let apply_lbl = if routing_dirty {
                        "Apply Pending Engine Config *"
                    } else {
                        "Apply Pending Engine Config"
                    };
                    if ui.add_enabled(routing_dirty, egui::Button::new(apply_lbl)).clicked() {
                        action = Some(MenuAction::ApplyPendingEngine);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button(RichText::new("Emergency Flush Routes (Ctrl+Shift+F)").color(RED)).clicked() {
                        action = Some(MenuAction::FlushRoutes);
                        ui.close_menu();
                    }
                });

                ui.menu_button("View", |ui| {
                    ui.checkbox(&mut cx.st.show_inspector, "Show Left Adapter Inspector");
                    ui.checkbox(&mut cx.st.show_cards, "Show Interface Cards Strip");
                    ui.checkbox(&mut cx.st.show_sparkline, "Show Throughput Sparkline");
                    ui.checkbox(&mut cx.st.show_ticker, "Show Flight Recorder Ticker");
                    ui.separator();

                    ui.menu_button("Layout Presets", |ui| {
                        if ui.button("Full Telemetry Deck (Default)").clicked() {
                            cx.st.show_inspector = true;
                            cx.st.show_cards = true;
                            cx.st.show_sparkline = true;
                            cx.st.show_ticker = true;
                            cx.st.show_tabs = true;
                            ui.close_menu();
                        }
                        if ui.button("Compact Mini-Monitor (Header + Cards + Graph)").clicked() {
                            cx.st.show_inspector = false;
                            cx.st.show_cards = true;
                            cx.st.show_sparkline = true;
                            cx.st.show_ticker = true;
                            cx.st.show_tabs = false;
                            ui.close_menu();
                        }
                        if ui.button("Matrix Focus (Hide Graph)").clicked() {
                            cx.st.show_inspector = true;
                            cx.st.show_cards = true;
                            cx.st.show_sparkline = false;
                            cx.st.show_ticker = true;
                            cx.st.show_tabs = true;
                            ui.close_menu();
                        }
                    });

                    ui.menu_button("Graph Smoothing", |ui| {
                        for style in SparklineStyle::ALL {
                            if ui.radio_value(&mut cx.st.sparkline_style, style, style.label()).clicked() {
                                ui.close_menu();
                            }
                        }
                    });

                    ui.menu_button("Telemetry Refresh Rate", |ui| {
                        let mut interval = cx.st.telemetry_interval_ms;
                        for (ms, label) in REFRESH_RATES {
                            if ui.radio_value(&mut interval, ms, label).clicked() {
                                action = Some(MenuAction::SetTelemetryInterval(ms));
                                ui.close_menu();
                            }
                        }
                    });

                    ui.menu_button("UI Density Scale", |ui| {
                        for (scale, label) in UI_SCALES {
                            let active = (cx.st.ui_scale - scale).abs() < 0.01;
                            if ui.radio(active, label).clicked() {
                                cx.st.ui_scale = scale;
                                ui.close_menu();
                            }
                        }
                    });
                });

                ui.menu_button("Logs", |ui| {
                    if ui.button("Export Filtered Logs (.jsonl)").clicked() {
                        action = Some(MenuAction::ExportFilteredLogs);
                        ui.close_menu();
                    }
                    if ui.button("Dump 2,000-Event Flight Recorder").clicked() {
                        action = Some(MenuAction::DumpFlightRecorder);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("Clear Live Log Buffer").clicked() {
                        action = Some(MenuAction::ClearLogs);
                        ui.close_menu();
                    }
                });

                ui.menu_button("Help", |ui| {
                    if ui.button("Keyboard Shortcuts & Architecture").clicked() {
                        cx.st.help_modal_open = true;
                        ui.close_menu();
                    }
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(RichText::new("×").color(TEXT_DIM)).on_hover_text("Hide menu bar (Alt)").clicked() {
                        cx.st.menu_bar_open = false;
                    }
                });
            });
        });

    if let Some(act) = action {
        execute_action(ctx, cx, act);
    }
}

fn execute_action(ctx: &egui::Context, cx: &mut Cx, act: MenuAction) {
    match act {
        MenuAction::ExportProfile => {
            let path = documents_dir().join("ncc-profile.json");
            match serde_json::to_string_pretty(&cx.model.policy).and_then(|json| {
                std::fs::write(&path, json).map_err(serde_json::Error::io)
            }) {
                Ok(()) => cx.st.flash(format!("exported config profile → {}", path.display())),
                Err(e) => cx.st.flash(format!("profile export failed: {e}")),
            }
        }
        MenuAction::ImportProfile => {
            let path = documents_dir().join("ncc-profile.json");
            match std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|raw| {
                serde_json::from_str::<PolicySet>(&raw).map_err(|e| e.to_string())
            }) {
                Ok(pol) => {
                    cx.model.policy = pol.clone();
                    cx.st.draft = None;
                    cx.st.routing = RoutingEngineDraft::from_policy(&pol);
                    cx.tp.send(Request::SetPolicy(Box::new(pol)));
                    cx.st.flash(format!("imported config profile ← {}", path.display()));
                }
                Err(e) => cx.st.flash(format!("profile import failed ({}): {e}", path.display())),
            }
        }
        MenuAction::ResetDefaults => {
            let mut pol = cx.model.policy.clone();
            pol.routing_mode = EngineRoutingMode::default();
            pol.lb_strategy = LoadBalanceStrategy::default();
            pol.multi_wan = MultiWanConfig::default();
            pol.upstream = UpstreamConfig::None;
            pol.kill_switch_strict = false;
            pol.dns_leak_protection = true;
            for (idx, n) in pol.nics.iter_mut().enumerate() {
                n.priority_rank = (idx + 1).min(u8::MAX as usize) as u8;
                n.lb_weight = 50;
                n.enabled = true;
                n.kill_switch_strict = false;
            }
            cx.model.policy = pol.clone();
            cx.st.draft = None;
            cx.st.routing = RoutingEngineDraft::from_policy(&pol);
            cx.st.show_inspector = true;
            cx.st.show_cards = true;
            cx.st.show_sparkline = true;
            cx.st.show_ticker = true;
            cx.st.show_tabs = true;
            cx.st.sparkline_style = SparklineStyle::default();
            cx.st.telemetry_interval_ms = 250;
            cx.st.ui_scale = 1.0;
            cx.tp.send(Request::SetPolicy(Box::new(pol)));
            cx.tp.send(Request::SetTelemetryInterval { interval_ms: 250 });
            cx.st.flash("settings reset to defaults");
        }
        MenuAction::ExitUi => {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        MenuAction::ToggleTunnel => {
            trigger_tunnel_toggle(cx);
        }
        MenuAction::SetRoutingMode(mode) => {
            let mut pol = cx.model.policy.clone();
            pol.routing_mode = mode;
            cx.model.policy = pol.clone();
            if !cx.st.routing.dirty {
                cx.st.routing.routing_mode = mode;
            }
            cx.tp.send(Request::SetPolicy(Box::new(pol)));
            cx.st.flash(format!("routing mode: {}", mode.label()));
        }
        MenuAction::ApplyPendingEngine => {
            let mut pol = cx.model.policy.clone();
            cx.st.routing.apply_to(&mut pol);
            cx.model.policy = pol.clone();
            cx.st.routing.from_rev = Some(pol.revision);
            cx.st.routing.dirty = false;
            cx.st.routing.note = Some((true, "engine config submitted to daemon".into()));
            cx.st.draft = None;
            cx.tp.send(Request::SetPolicy(Box::new(pol)));
            cx.st.flash("multi-WAN engine configuration applied");
        }
        MenuAction::FlushRoutes => {
            cx.tp.send(Request::FlushRoutes);
            cx.st.flash("emergency flush requested");
        }
        MenuAction::SetTelemetryInterval(ms) => {
            cx.st.telemetry_interval_ms = ms;
            cx.tp.send(Request::SetTelemetryInterval { interval_ms: ms });
            cx.st.flash(format!("telemetry refresh rate: {ms} ms"));
        }
        MenuAction::ExportFilteredLogs => {
            let needle = cx.st.log_search.to_ascii_lowercase();
            let path = documents_dir().join(format!("ncc-routing-log-{}.jsonl", crate::util::now_ms()));
            let res = std::fs::File::create(&path).and_then(|f| {
                let mut w = std::io::BufWriter::new(f);
                logs_view::write_jsonl(&mut w, cx.model.logs.iter().filter(|e| logs_view::matches(e, cx.st.log_filter, &needle)))
            });
            match res {
                Ok(n) => cx.st.flash(format!("exported {n} filtered logs → {}", path.display())),
                Err(e) => cx.st.flash(format!("log export failed: {e}")),
            }
        }
        MenuAction::DumpFlightRecorder => {
            let path = documents_dir().join(format!("ncc-flight-recorder-{}.jsonl", crate::util::now_ms()));
            let skip = cx.model.logs.len().saturating_sub(2000);
            let res = std::fs::File::create(&path).and_then(|f| {
                let mut w = std::io::BufWriter::new(f);
                logs_view::write_jsonl(&mut w, cx.model.logs.iter().skip(skip))
            });
            match res {
                Ok(n) => cx.st.flash(format!("dumped {n} flight recorder events → {}", path.display())),
                Err(e) => cx.st.flash(format!("flight recorder dump failed: {e}")),
            }
        }
        MenuAction::ClearLogs => {
            cx.model.logs.clear();
            cx.model.markers.clear();
            cx.st.flash("live log buffer cleared");
        }
    }
}

pub fn show_help_modal(ctx: &egui::Context, cx: &mut Cx) {
    if !cx.st.help_modal_open {
        return;
    }

    let mut open = cx.st.help_modal_open;
    egui::Window::new("NETCONTROLCENTER · HELP & INVARIANTS")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .default_width(520.0)
        .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
        .frame(
            Frame::window(&ctx.style())
                .fill(SURFACE)
                .stroke(Stroke::new(1.0_f32, theme::BORDER_HOT))
                .rounding(theme::rounding())
                .inner_margin(Margin::same(14.0)),
        )
        .show(ctx, |ui| {
            ui.label(RichText::new("KEYBOARD SHORTCUTS").size(10.5).color(CYAN).strong());
            ui.add_space(4.0);
            Frame::none()
                .fill(CANVAS)
                .stroke(theme::hairline())
                .rounding(theme::rounding())
                .inner_margin(Margin::same(8.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::Grid::new("help_shortcuts_grid").num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
                        ui.label(RichText::new("Alt (tap)").size(11.0).color(TEXT).strong());
                        ui.label(RichText::new("Toggle native top menu bar").size(11.0).color(TEXT_DIM));
                        ui.end_row();
                        ui.label(RichText::new("Ctrl + Shift + C").size(11.0).color(TEXT).strong());
                        ui.label(RichText::new("Connect / Disconnect master tunnel").size(11.0).color(TEXT_DIM));
                        ui.end_row();
                        ui.label(RichText::new("Ctrl + Shift + F").size(11.0).color(TEXT).strong());
                        ui.label(RichText::new("Emergency flush all steering routes & WFP filters").size(11.0).color(TEXT_DIM));
                        ui.end_row();
                    });
                });

            ui.add_space(10.0);
            ui.label(RichText::new("ARCHITECTURE INVARIANTS").size(10.5).color(GREEN).strong());
            ui.add_space(4.0);
            Frame::none()
                .fill(CANVAS)
                .stroke(theme::hairline())
                .rounding(theme::rounding())
                .inner_margin(Margin::same(8.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    for (title, body) in [
                        ("Unprivileged IPC Boundary", "net-ui holds zero admin/driver state; all policy and telemetry cross the named-pipe shared-proto boundary."),
                        ("AutoEco Metered Protection", "Flows marked AutoEco strictly skip metered adapters during failover and spillover."),
                        ("EWMA Spillover Damping", "BandwidthSpillover tracks primary utilization via EWMA (alpha = 0.25) with sticky flow admission and a 2.0 s minimum hold window."),
                        ("Dual-Hop + Kill-Switch", "Gateway vs WAN RTT probes isolate local link issues from upstream ISP loss; strict kill-switch blocks traffic if the tunnel drops."),
                    ] {
                        ui.label(RichText::new(title).size(11.0).color(TEXT).strong());
                        ui.label(RichText::new(body).size(10.5).color(TEXT_FAINT));
                        ui.add_space(4.0);
                    }
                });
        });

    cx.st.help_modal_open = open;
}
