//! Fixed 275px adapter inspector (left sidebar).

use super::Cx;
use crate::model::{health, Health};
use crate::theme::{self, BORDER, GREEN, RED, SURFACE, TEXT, TEXT_DIM, TEXT_FAINT};
use crate::util::{fmt_link_speed, fmt_ms, fmt_rate};
use crate::widgets::{badge, section};
use eframe::egui::{self, vec2, Align2, Frame, Margin, Pos2, RichText, Sense, Shape, Stroke};
use shared_proto::inspector::ProbeKind;
use shared_proto::message::Request;
use shared_proto::policy::{LinkClass, NicRole};
use std::time::{Duration, Instant};

pub const WIDTH: f32 = 275.0;

pub fn show(ctx: &egui::Context, cx: &mut Cx) {
    egui::SidePanel::left("adapter_inspector")
        .exact_width(WIDTH)
        .resizable(false)
        .frame(Frame::none().fill(SURFACE).stroke(theme::hairline()).inner_margin(Margin::same(12.0)))
        .show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                let inner_w = (ui.available_width() - 10.0).max(200.0);
                ui.set_width(inner_w);
                ui.set_max_width(inner_w);
                body(ui, cx);
            });
        });
}

fn arc_points(center: Pos2, radius: f32, frac: f32) -> Vec<Pos2> {
    let steps = ((frac * 96.0).ceil() as usize).max(2);
    let start = -std::f32::consts::FRAC_PI_2;
    (0..=steps)
        .map(|i| {
            let a = start + frac * std::f32::consts::TAU * (i as f32 / steps as f32);
            center + vec2(a.cos(), a.sin()) * radius
        })
        .collect()
}

fn body(ui: &mut egui::Ui, cx: &mut Cx) {
    let nic = cx.st.selected;
    let adapter = cx.model.adapter(nic).cloned();
    let name = cx.model.nic_display_name(nic);
    let color = cx.model.nic_color(nic);
    let color_name = cx.model.nic_color_name(nic);
    let is_metered = cx
        .model
        .nic_policy(nic)
        .map(|p| p.is_metered)
        .unwrap_or_else(|| adapter.as_ref().is_some_and(|a| a.class == LinkClass::Metered));
    let sample = cx.model.sample(nic).cloned();
    let h = sample.as_ref().map(health).unwrap_or(Health::Down);

    let mut remove_clicked = false;
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 22.0),
        egui::Layout::right_to_left(egui::Align::Center),
        |ui| {
            if ui
                .add(egui::Button::new(RichText::new("×").color(RED)).small())
                .on_hover_text("Remove source from active pool")
                .clicked()
            {
                remove_clicked = true;
            }
            badge(ui, if is_metered { "METERED" } else { "UNMETERED" }, color);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(name.to_ascii_uppercase())
                            .color(color)
                            .size(13.0)
                            .strong(),
                    )
                    .truncate(),
                );
            });
        },
    );
    if remove_clicked {
        cx.model.policy.nics.retain(|p| p.id != nic);
        cx.st.routing.nics.retain(|p| p.id != nic);
        if let Some(first) = cx.model.ordered_nic_ids().first().copied() {
            cx.st.selected = first;
        }
        cx.tp.send(Request::RemoveNicSource { id: nic });
        cx.st.flash("source removed from pool");
        return;
    }
    ui.add_space(6.0);

    // Status ring.
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 148.0), Sense::hover());
    let center = rect.center();
    let radius = 56.0;
    let link_bytes = adapter.as_ref().map(|a| a.link_speed_bps / 8).filter(|&v| v > 0).unwrap_or(12_500_000) as f32;
    let load = sample.as_ref().map(|s| (s.rx_bps + s.tx_bps) as f32 / link_bytes).unwrap_or(0.0);
    let frac = if h == Health::Down { 0.0 } else { load.clamp(0.02, 1.0) };
    let ring_color = match h {
        Health::Healthy => color,
        _ => RED,
    };
    let p = ui.painter();
    p.circle_stroke(center, radius, Stroke::new(8.0_f32, BORDER));
    if frac > 0.0 {
        p.add(Shape::line(arc_points(center, radius, frac), Stroke::new(8.0_f32, ring_color)));
    }
    let gw_rtt = sample.as_ref().and_then(|s| s.gateway_rtt_ms);
    let wan_rtt = sample.as_ref().and_then(|s| s.wan_rtt_ms.or(s.latency_ms));
    p.text(center + vec2(0.0, -14.0), Align2::CENTER_CENTER, fmt_ms(wan_rtt), theme::mono(19.0), TEXT);
    let (status, scol) = match h {
        Health::Healthy => ("HEALTHY", GREEN),
        Health::Degraded => ("DEGRADED", RED),
        Health::Down => ("DOWN", RED),
    };
    p.text(center + vec2(0.0, 6.0), Align2::CENTER_CENTER, status, theme::mono(10.0), scol);
    p.text(center + vec2(0.0, 21.0), Align2::CENTER_CENTER, format!("GW {}", fmt_ms(gw_rtt)), theme::mono(9.0), TEXT_DIM);
    if let Some(s) = &sample {
        p.text(center + vec2(0.0, 34.0), Align2::CENTER_CENTER, format!("↓{}", fmt_rate(s.rx_bps)), theme::mono(9.0), TEXT_DIM);
    }

    section(ui, "CONNECTION DETAILS");
    let dash = || "—".to_owned();
    let ssid = adapter.as_ref().and_then(|a| a.wifi.as_ref().map(|w| w.ssid.clone())).unwrap_or_else(|| "N/A (wired/tether)".into());
    let rows: Vec<(&str, String)> = vec![
        ("Gateway RTT", fmt_ms(gw_rtt)),
        ("WAN RTT", fmt_ms(wan_rtt)),
        ("IPv4", adapter.as_ref().and_then(|a| a.ipv4.first().cloned()).unwrap_or_else(dash)),
        ("Gateway", adapter.as_ref().and_then(|a| a.gateway.clone()).unwrap_or_else(dash)),
        ("SSID / ISP", ssid),
        ("Adapter", adapter.as_ref().map(|a| a.name.clone()).unwrap_or_else(dash)),
        ("Hardware", adapter.as_ref().map(|a| a.description.clone()).unwrap_or_else(dash)),
        ("MAC", adapter.as_ref().map(|a| a.mac_string()).unwrap_or_else(dash)),
        ("Link / MTU", adapter.as_ref().map(|a| format!("{} / {}", fmt_link_speed(a.link_speed_bps), a.mtu)).unwrap_or_else(dash)),
    ];
    egui::Grid::new("conn_details").num_columns(2).spacing([10.0, 4.0]).min_col_width(68.0).max_col_width(160.0).show(ui, |ui| {
        ui.label(RichText::new("Color Tag").color(TEXT_FAINT).size(10.5));
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
            ui.painter().rect_filled(r, theme::rounding(), color);
            ui.label(RichText::new(color_name).size(11.0));
        });
        ui.end_row();
        for (k, v) in rows {
            ui.label(RichText::new(k).color(TEXT_FAINT).size(10.5));
            ui.label(RichText::new(v).size(11.0));
            ui.end_row();
        }
    });

    steering(ui, cx);
    diagnostics(ui, cx);
    caps(ui, cx);
}

fn steering(ui: &mut egui::Ui, cx: &mut Cx) {
    section(ui, "STEERING & PRIORITY");
    let nic = cx.st.selected;
    let fallback_name = cx.model.nic_policy(nic).map(|p| p.name.clone()).unwrap_or_else(|| format!("NIC {}", nic.0));
    let Some(d) = cx.st.draft.as_mut() else { return };
    let mut changed = false;
    let mut rename_now = false;
    egui::Grid::new("steer_grid").num_columns(2).spacing([10.0, 4.0]).min_col_width(82.0).show(ui, |ui| {
        ui.label(RichText::new("Custom Alias").color(TEXT_FAINT).size(10.5));
        ui.horizontal(|ui| {
            let resp = ui.add(egui::TextEdit::singleline(&mut d.custom_alias).hint_text(fallback_name).desired_width(96.0));
            changed |= resp.changed();
            if ui.button(RichText::new("SET").size(10.0)).on_hover_text("Rename source immediately").clicked()
                || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                rename_now = true;
            }
        });
        ui.end_row();
        ui.label(RichText::new("WAN Probe").color(TEXT_FAINT).size(10.5));
        changed |= ui.add(egui::TextEdit::singleline(&mut d.probe_wan_target).hint_text("1.1.1.1").desired_width(136.0)).changed();
        ui.end_row();
        ui.label(RichText::new("Priority Rank").color(TEXT_FAINT).size(10.5));
        changed |= ui.add(egui::DragValue::new(&mut d.priority_rank).range(1..=16).prefix("P")).changed();
        ui.end_row();
        ui.label(RichText::new("LB Weight").color(TEXT_FAINT).size(10.5));
        changed |= ui.add(egui::DragValue::new(&mut d.lb_weight).range(1..=100)).changed();
        ui.end_row();
        ui.label(RichText::new("Metered").color(TEXT_FAINT).size(10.5));
        changed |= ui.checkbox(&mut d.is_metered, "Metered link").changed();
        ui.end_row();
        ui.label(RichText::new("Enabled").color(TEXT_FAINT).size(10.5));
        changed |= ui.checkbox(&mut d.enabled, "Interface active").changed();
        ui.end_row();
        ui.label(RichText::new("Role").color(TEXT_FAINT).size(10.5));
        egui::ComboBox::from_id_salt("role").width(110.0).selected_text(role_label(d.role)).show_ui(ui, |ui| {
            for r in [NicRole::Primary, NicRole::Backup, NicRole::Spillover, NicRole::Disabled] {
                changed |= ui.selectable_value(&mut d.role, r, role_label(r)).changed();
            }
        });
        ui.end_row();
        ui.label(RichText::new("Spillover").color(TEXT_FAINT).size(10.5));
        changed |= ui.add(egui::DragValue::new(&mut d.spillover_kbps).range(0..=10_000_000).speed(32.0).suffix(" KB/s")).changed();
        ui.end_row();
    });
    d.dirty |= changed;
    if rename_now {
        let alias = d.custom_alias.trim().to_owned();
        if let Some(p) = cx.model.policy.nics.iter_mut().find(|p| p.id == nic) {
            p.custom_alias = alias.clone();
        }
        if let Some(p) = cx.st.routing.nics.iter_mut().find(|p| p.id == nic) {
            p.custom_alias = alias.clone();
        }
        cx.tp.send(Request::RenameNicSource { id: nic, custom_alias: alias.clone() });
        cx.st.flash(if alias.is_empty() { "source alias cleared".to_owned() } else { format!("renamed to '{alias}'") });
    }
}

fn role_label(r: NicRole) -> &'static str {
    match r {
        NicRole::Primary => "Primary",
        NicRole::Backup => "Backup",
        NicRole::Spillover => "Spillover",
        NicRole::Disabled => "Disabled",
    }
}

fn diagnostics(ui: &mut egui::Ui, cx: &mut Cx) {
    section(ui, "LINK DIAGNOSTICS");
    let nic = cx.st.selected;
    let stale = Duration::from_secs(20);
    cx.st.probe_pending.retain(|_, t| t.elapsed() < stale);
    for (kind, label) in [(ProbeKind::Latency, "Run Latency & Jitter Test"), (ProbeKind::Bufferbloat, "Run Anti-Bufferbloat Test")] {
        let pending = cx.st.probe_pending.contains_key(&(nic, kind));
        ui.add_enabled_ui(!pending && cx.model.state == shared_proto::telemetry::ConnState::Connected, |ui| {
            if ui.add_sized([ui.available_width(), 26.0], egui::Button::new(label)).clicked() {
                cx.tp.send(Request::RunProbe { nic, kind });
                cx.st.probe_pending.insert((nic, kind), Instant::now());
            }
        });
        if pending {
            ui.label(RichText::new("RUNNING…").size(10.5).color(TEXT_DIM));
        } else if let Some(r) = cx.model.probes.get(&(nic, kind)) {
            match kind {
                ProbeKind::Latency => {
                    let lc = if r.loss_pct > 1.0 { RED } else { TEXT };
                    ui.label(RichText::new(format!("RTT {:.0} ms · JIT {:.1} ms · LOSS {:.1}%", r.avg_ms, r.jitter_ms, r.loss_pct)).size(10.5).color(lc));
                }
                ProbeKind::Bufferbloat => {
                    let grade = r.bloat_grade().unwrap_or('?');
                    let gc = if matches!(grade, 'D' | 'F') { RED } else if matches!(grade, 'A' | 'B') { GREEN } else { TEXT };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("GRADE {grade}")).size(11.0).color(gc).strong());
                        ui.label(RichText::new(format!("+{:.0} ms under load · p95 {:.0} ms", r.bloat_ms.unwrap_or(0.0), r.p95_ms)).size(10.5).color(TEXT_DIM));
                    });
                }
            }
        } else {
            ui.label(RichText::new("no result yet").size(10.5).color(TEXT_FAINT));
        }
        ui.add_space(2.0);
    }
    if cx.model.state != shared_proto::telemetry::ConnState::Connected {
        ui.label(RichText::new("Probes require CONNECTED state").size(10.0).color(TEXT_FAINT));
    }
}

fn caps(ui: &mut egui::Ui, cx: &mut Cx) {
    section(ui, "HTB RATE LIMIT");
    let nic = cx.st.selected;
    if let Some(d) = cx.st.draft.as_mut() {
        let mut changed = false;
        egui::Grid::new("caps_grid").num_columns(2).spacing([10.0, 4.0]).min_col_width(88.0).show(ui, |ui| {
            ui.label(RichText::new("Max RX Limit").color(TEXT_FAINT).size(10.5));
            changed |= ui.add(egui::DragValue::new(&mut d.rx_kbps).range(0..=10_000_000).speed(32.0).suffix(" KB/s")).changed();
            ui.end_row();
            ui.label(RichText::new("Max TX Limit").color(TEXT_FAINT).size(10.5));
            changed |= ui.add(egui::DragValue::new(&mut d.tx_kbps).range(0..=10_000_000).speed(32.0).suffix(" KB/s")).changed();
            ui.end_row();
        });
        d.dirty |= changed;
        ui.label(RichText::new("0 = unlimited").size(10.0).color(TEXT_FAINT));
        ui.add_space(4.0);
        let dirty = d.dirty;
        let mut apply = false;
        ui.horizontal(|ui| {
            let label = if dirty { "APPLY CHANGES *" } else { "APPLY CHANGES" };
            if ui.add_enabled(dirty, egui::Button::new(label)).clicked() {
                apply = true;
            }
        });
        if apply {
            let mut pol = cx.model.policy.clone();
            let idx = match pol.nics.iter().position(|p| p.id == nic) {
                Some(i) => i,
                None => {
                    pol.nics.push(cx.model.nic_policy_or_default(nic));
                    pol.nics.len() - 1
                }
            };
            d.apply_to(&mut pol.nics[idx]);
            d.dirty = false;
            d.from_rev = pol.revision;
            cx.model.policy = pol.clone();
            if !cx.st.routing.dirty {
                cx.st.routing = crate::state::RoutingEngineDraft::from_policy(&pol);
            }
            cx.tp.send(Request::SetPolicy(Box::new(pol)));
            cx.st.status_msg = Some(("policy submitted".into(), Instant::now()));
        }
    }
    ui.add_space(4.0);
    if ui.add_sized([ui.available_width(), 26.0], egui::Button::new("Reset Adapter Statistics")).clicked() {
        cx.tp.send(Request::ResetStats { nic });
        cx.st.flash("adapter statistics reset requested");
    }
    ui.add_space(8.0);
}
