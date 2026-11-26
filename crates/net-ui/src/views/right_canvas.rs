//! Right master canvas: header, dynamic N-interface cards, full-width graph, tabbed workspace.

use super::{logs_view, process_matrix, routing_view, sparkline, upstream_view, Cx};
use crate::model::{health, Health, LinkState};
use crate::state::Tab;
use crate::theme::{self, AMBER, BORDER, CANVAS, CYAN, ELEVATED, GREEN, RED, SURFACE, TEXT, TEXT_DIM, TEXT_FAINT};
use crate::util::fmt_rate;
use crate::widgets::{badge, conn_color, conn_label, master_toggle, pill};
use eframe::egui::{self, vec2, Align, Align2, Frame, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke};
use shared_proto::message::Request;
use shared_proto::policy::{EngineRoutingMode, NicId, UpstreamConfig};
use shared_proto::telemetry::{ConnState, NicSteeringRole};
use std::time::{Duration, Instant};

pub fn show(ctx: &egui::Context, cx: &mut Cx) {
    egui::CentralPanel::default().frame(Frame::none().fill(CANVAS).inner_margin(Margin::same(14.0))).show(ctx, |ui| {
        header(ui, cx);
        ui.add_space(6.0);
        if cx.st.show_cards {
            interfaces_bar(ui, cx);
            ui.add_space(4.0);
            cards(ui, cx);
            ui.add_space(8.0);
        }
        if cx.st.show_sparkline {
            graph_row(ui, cx);
            ui.add_space(8.0);
        }
        if cx.st.show_tabs {
            tabs(ui, cx);
        }
    });
}

fn upstream_badge(cfg: &UpstreamConfig) -> (String, egui::Color32) {
    match cfg {
        UpstreamConfig::None => ("DIRECT".into(), TEXT_DIM),
        UpstreamConfig::Socks5 { host, port, .. } => (format!("SOCKS5 {host}:{port}"), CYAN),
        UpstreamConfig::WireGuard { endpoint, .. } => (format!("WIREGUARD {endpoint}"), CYAN),
    }
}

fn header(ui: &mut egui::Ui, cx: &mut Cx) {
    let state = cx.model.state;
    let link_up = cx.model.link == LinkState::Up;
    let now = Instant::now();
    let lock_active = cx.st.toggle_lock_until.is_some_and(|t| now < t);
    let locked = state.is_transitioning() || lock_active || !link_up;

    ui.horizontal(|ui| {
        let menu_open = cx.st.menu_bar_open;
        let menu_btn = egui::Button::new(RichText::new("≡ ALT").size(10.0).color(if menu_open { CYAN } else { TEXT_DIM }))
            .stroke(Stroke::new(1.0_f32, if menu_open { CYAN.gamma_multiply(0.65) } else { BORDER }))
            .fill(if menu_open { CYAN.gamma_multiply(0.12) } else { SURFACE });
        if ui.add(menu_btn).on_hover_text("Toggle menu bar (Alt)").clicked() {
            cx.st.menu_bar_open = !cx.st.menu_bar_open;
        }
        ui.add_space(4.0);
        let c = if link_up { conn_color(state) } else { RED };
        let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 5.0, c);
        ui.vertical(|ui| {
            ui.label(RichText::new(if link_up { conn_label(state) } else { "DAEMON OFFLINE" }).color(c).size(15.0).strong());
            let (links_up, total) = cx.model.latest.as_ref().map(|t| (t.nics.iter().filter(|n| n.up).count(), t.nics.len())).unwrap_or((0, 0));
            let (rx, tx) = cx
                .model
                .latest
                .as_ref()
                .map(|t| t.nics.iter().fold((0u64, 0u64), |a, n| (a.0 + n.rx_bps, a.1 + n.tx_bps)))
                .unwrap_or((0, 0));
            ui.label(RichText::new(format!("{links_up}/{total} links · ↓ {} · ↑ {}", fmt_rate(rx), fmt_rate(tx))).size(10.5).color(TEXT_DIM));
        });
        ui.add_space(8.0);
        let (txt, col) = upstream_badge(&cx.model.policy.upstream);
        badge(ui, &txt, col);
        ui.add_space(4.0);
        let mut mode = cx.model.policy.routing_mode;
        let mut mode_changed = false;
        egui::ComboBox::from_id_salt("header_routing_mode")
            .width(168.0)
            .selected_text(mode.label())
            .show_ui(ui, |ui| {
                for m in EngineRoutingMode::ALL {
                    if ui.selectable_value(&mut mode, m, m.label()).on_hover_text(m.description()).changed() {
                        mode_changed = true;
                    }
                }
            });
        if mode_changed {
            let mut pol = cx.model.policy.clone();
            pol.routing_mode = mode;
            cx.model.policy = pol.clone();
            if !cx.st.routing.dirty {
                cx.st.routing.routing_mode = mode;
            }
            cx.tp.send(Request::SetPolicy(Box::new(pol)));
            cx.st.flash(format!("routing mode: {}", mode.label()));
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if toggle(ui, cx, state, locked) {
                cx.st.toggle_lock_until = Some(now + Duration::from_millis(2500));
            }
            ui.add_space(8.0);
            flush_button(ui, cx);
        });
    });
}

/// Returns true when a state change was requested.
fn toggle(ui: &mut egui::Ui, cx: &mut Cx, state: ConnState, locked: bool) -> bool {
    let resp = master_toggle(ui, state, locked);
    if resp.clicked() && !locked {
        match state.toggle_target() {
            Some(ConnState::Connecting) => cx.tp.send(Request::Connect),
            Some(ConnState::Disconnecting) => cx.tp.send(Request::Disconnect),
            _ => return false,
        }
        return true;
    }
    false
}

fn flush_button(ui: &mut egui::Ui, cx: &mut Cx) {
    let armed = cx.st.confirm_flush.is_some_and(|t| t.elapsed() < Duration::from_secs(3));
    if !armed {
        cx.st.confirm_flush = None;
    }
    let label = if armed { "CONFIRM FLUSH?" } else { "FLUSH ROUTES" };
    let btn = egui::Button::new(RichText::new(label).color(RED).size(10.5)).stroke(Stroke::new(1.0_f32, RED.gamma_multiply(if armed { 1.0 } else { 0.5 }))).fill(if armed { RED.gamma_multiply(0.18) } else { SURFACE });
    let resp = ui.add(btn).on_hover_text("Emergency: remove all steering routes and WFP filters now (click twice)");
    if resp.clicked() {
        if armed {
            cx.tp.send(Request::FlushRoutes);
            cx.st.confirm_flush = None;
            cx.st.flash("flush requested");
        } else {
            cx.st.confirm_flush = Some(Instant::now());
        }
    }
    if armed {
        ui.ctx().request_repaint_after(Duration::from_millis(200));
    }
}

fn interfaces_bar(ui: &mut egui::Ui, cx: &mut Cx) {
    ui.horizontal(|ui| {
        ui.label(RichText::new("ACTIVE INTERFACES").size(10.0).color(TEXT_FAINT));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let btn = egui::Button::new(RichText::new("+ ADD SOURCE").size(10.0).color(CYAN))
                .stroke(Stroke::new(1.0_f32, CYAN.gamma_multiply(0.5)))
                .fill(SURFACE);
            if ui.add(btn).on_hover_text("Discover host adapters and add a new source").clicked() {
                cx.st.add_source.open = true;
                cx.tp.send(Request::DiscoverHostAdapters);
            }
        });
    });
}

fn role_badge_info(role: NicSteeringRole, enabled: bool) -> (String, egui::Color32) {
    if !enabled {
        return ("OFFLINE".to_owned(), TEXT_FAINT);
    }
    match role {
        NicSteeringRole::ActivePrimary => ("ACTIVE · 100%".to_owned(), GREEN),
        NicSteeringRole::FailoverActive => ("FAILOVER ACTIVE".to_owned(), AMBER),
        NicSteeringRole::LoadBalanceActive { share_pct } => (format!("LB ACTIVE · {share_pct}%"), CYAN),
        NicSteeringRole::Standby => ("STANDBY".to_owned(), TEXT_DIM),
        NicSteeringRole::Recovering { remaining_secs } => (format!("RECOVERING ({remaining_secs}s)"), AMBER),
        NicSteeringRole::Degraded => ("DEGRADED".to_owned(), RED),
        NicSteeringRole::Offline => ("DOWN".to_owned(), RED),
    }
}

fn truncate_to_width(
    painter: &egui::Painter,
    text: &str,
    font: egui::FontId,
    color: egui::Color32,
    max_width: f32,
) -> String {
    if max_width <= 8.0 {
        return String::new();
    }
    if painter
        .layout_no_wrap(text.to_owned(), font.clone(), color)
        .size()
        .x
        <= max_width
    {
        return text.to_owned();
    }
    let mut chars: Vec<char> = text.chars().collect();
    while !chars.is_empty() {
        chars.pop();
        let candidate = format!("{}...", chars.iter().collect::<String>().trim_end());
        if painter
            .layout_no_wrap(candidate.clone(), font.clone(), color)
            .size()
            .x
            <= max_width
        {
            return candidate;
        }
    }
    "...".to_owned()
}

fn cards(ui: &mut egui::Ui, cx: &mut Cx) {
    let nics = cx.model.ordered_nic_ids();
    if nics.is_empty() {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 98.0), Sense::hover());
        let p = ui.painter_at(rect);
        p.rect_filled(rect, theme::rounding(), SURFACE);
        p.rect_stroke(rect, theme::rounding(), theme::hairline());
        p.text(rect.center(), Align2::CENTER_CENTER, "awaiting interface telemetry…", theme::mono(11.0), TEXT_DIM);
        return;
    }
    let cols = ((ui.available_width() / 245.0).floor() as usize).clamp(1, nics.len().min(4));
    for (row_idx, chunk) in nics.chunks(cols).enumerate() {
        if row_idx > 0 {
            ui.add_space(6.0);
        }
        ui.columns(cols, |row_cols| {
            for (col, &nic) in row_cols.iter_mut().zip(chunk.iter()) {
                card(col, cx, nic);
            }
        });
    }
}

fn card(ui: &mut egui::Ui, cx: &mut Cx, nic: NicId) {
    let title = cx.model.nic_display_name(nic);
    let pol = cx.model.nic_policy_or_default(nic);
    let color = cx.model.nic_color(nic);
    let selected = cx.st.selected == nic;
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 98.0), Sense::click());
    let sample = cx.model.sample(nic).cloned();
    let h = sample.as_ref().map(health).unwrap_or(Health::Down);
    let p = ui.painter_at(rect);
    p.rect_filled(rect, theme::rounding(), if selected || resp.hovered() { ELEVATED } else { SURFACE });
    p.rect_stroke(rect, theme::rounding(), Stroke::new(1.0_f32, if selected { color } else { BORDER }));
    if selected {
        p.rect_filled(Rect::from_min_size(rect.min, vec2(3.0, rect.height())), 0.0, color);
    }
    let hc = if !pol.enabled {
        TEXT_FAINT
    } else {
        match h {
            Health::Healthy => GREEN,
            _ => RED,
        }
    };
    p.circle_filled(rect.left_top() + vec2(15.0, 15.0), 4.0, hc);

    let meta = if pol.is_metered {
        format!("P{} W:{} M", pol.priority_rank, pol.lb_weight)
    } else {
        format!("P{} W:{}", pol.priority_rank, pol.lb_weight)
    };
    let meta_g = p.layout_no_wrap(meta, theme::mono(9.5), TEXT_DIM);
    let meta_x = rect.right() - 8.0 - meta_g.size().x;
    p.galley(Pos2::new(meta_x, rect.top() + 15.0 - meta_g.size().y * 0.5), meta_g, TEXT_DIM);

    let title_x = rect.left() + 24.0;
    let max_title_w = (meta_x - 12.0 - title_x).max(0.0);
    let clipped_title = truncate_to_width(&p, &title, theme::mono(11.5), color, max_title_w);
    p.text(
        Pos2::new(title_x, rect.top() + 15.0),
        Align2::LEFT_CENTER,
        clipped_title,
        theme::mono(11.5),
        color,
    );

    let role = sample.as_ref().map(|s| s.steering_role).unwrap_or(NicSteeringRole::Offline);
    let (role_lbl, role_col) = role_badge_info(role, pol.enabled);
    let role_g = p.layout_no_wrap(role_lbl, theme::mono(9.0), role_col);
    let role_rect = Rect::from_min_size(Pos2::new(rect.left() + 14.0, rect.top() + 28.0), role_g.size() + vec2(10.0, 4.0));
    p.rect_filled(role_rect, theme::rounding(), role_col.gamma_multiply(0.14));
    p.rect_stroke(role_rect, theme::rounding(), Stroke::new(1.0_f32, role_col.gamma_multiply(0.55)));
    p.galley(role_rect.min + vec2(5.0, 2.0), role_g, role_col);

    let (rx, tx) = sample.as_ref().map(|s| (s.rx_bps, s.tx_bps)).unwrap_or((0, 0));
    let rate_font = if rect.width() < 235.0 { 12.0 } else { 13.5 };
    p.text(rect.left_top() + vec2(12.0, 58.0), Align2::LEFT_CENTER, format!("↓ {}", fmt_rate(rx)), theme::mono(rate_font), TEXT);
    p.text(rect.left_top() + vec2(rect.width() * 0.52, 58.0), Align2::LEFT_CENTER, format!("↑ {}", fmt_rate(tx)), theme::mono(rate_font), TEXT_DIM);

    let gw_rtt = sample.as_ref().and_then(|s| s.gateway_rtt_ms);
    let wan_rtt = sample.as_ref().and_then(|s| s.wan_rtt_ms.or(s.latency_ms));
    let rtt_label = match (gw_rtt, wan_rtt) {
        (Some(g), Some(w)) => format!("GW/WAN {g:.0}/{w:.0}ms"),
        (Some(g), None) => format!("GW/WAN {g:.0}/--ms"),
        (None, Some(w)) => format!("GW/WAN --/{w:.0}ms"),
        (None, None) => "GW/WAN --/--".to_owned(),
    };
    let jit = cx.model.jitter_ms(nic);
    let jit_label = match jit {
        Some(j) => format!("JIT {j:.0}ms"),
        None => "JIT --".to_owned(),
    };
    let loss = sample.as_ref().map(|s| s.loss_pct).unwrap_or(0.0);
    let y = rect.bottom() - 13.0;
    let stat_font = if rect.width() < 245.0 { 9.0 } else { 9.5 };
    p.text(Pos2::new(rect.left() + 12.0, y), Align2::LEFT_CENTER, rtt_label, theme::mono(stat_font), if h == Health::Healthy { TEXT_DIM } else { RED });
    p.text(Pos2::new(rect.left() + rect.width() * 0.44, y), Align2::LEFT_CENTER, jit_label, theme::mono(stat_font), TEXT_DIM);
    p.text(Pos2::new(rect.right() - 12.0, y), Align2::RIGHT_CENTER, format!("LOSS {loss:.1}%"), theme::mono(stat_font), if loss > 1.0 { RED } else { TEXT_DIM });
    if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
        cx.st.selected = nic;
    }
}

fn graph_row(ui: &mut egui::Ui, cx: &mut Cx) {
    let h = 152.0;
    let w = ui.available_width();
    sparkline::show(ui, cx.model, cx.st.sparkline_style, vec2(w, h));
}

fn tabs(ui: &mut egui::Ui, cx: &mut Cx) {
    ui.horizontal(|ui| {
        for (tab, label) in [
            (Tab::Processes, "Process Matrix & Bypass"),
            (Tab::RoutingEngine, "Failover & LB Config"),
            (Tab::Logs, "Live Routing & Packet Logs"),
            (Tab::Upstream, "Upstream Proxy & VPN"),
        ] {
            if pill(ui, label, cx.st.tab == tab).clicked() {
                cx.st.tab = tab;
            }
        }
    });
    ui.add_space(4.0);
    let h = (ui.available_height() - 18.0).max(120.0);
    Frame::none().fill(SURFACE).stroke(theme::hairline()).rounding(theme::rounding()).inner_margin(Margin::same(8.0)).show(ui, |ui| {
        ui.set_min_height(h);
        ui.set_width(ui.available_width());
        match cx.st.tab {
            Tab::Processes => process_matrix::show(ui, cx, h),
            Tab::RoutingEngine => routing_view::show(ui, cx),
            Tab::Logs => logs_view::show(ui, cx, h),
            Tab::Upstream => upstream_view::show(ui, cx),
        }
    });
}
