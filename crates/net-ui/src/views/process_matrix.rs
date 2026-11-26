//! Tab 1: virtualized process matrix with inline policy editing, search filter, and sort-freeze.

use super::Cx;
use crate::model::RoutePolicy;
use crate::state::ProcFilter;
use crate::theme::{AMBER, CYAN, RED, TEXT, TEXT_DIM, TEXT_FAINT};
use crate::util::fmt_short;
use crate::widgets::{badge, pill};
use eframe::egui::{self, Align, Layout, RichText};
use egui_extras::{Column, TableBuilder};
use shared_proto::message::Request;
use shared_proto::policy::{NicId, ProcUpstream, Steer};
use shared_proto::telemetry::ProcessRow;
use std::collections::{HashMap, HashSet};

fn upstream_label(u: ProcUpstream) -> &'static str {
    match u {
        ProcUpstream::Inherit => "Default",
        ProcUpstream::Direct => "Direct",
        ProcUpstream::Proxy => "Upstream",
    }
}

pub fn matches_proc(r: &ProcessRow, filter: ProcFilter, needle_lc: &str) -> bool {
    let ok_filter = match filter {
        ProcFilter::All => true,
        ProcFilter::Active => r.rx_bps > 0 || r.tx_bps > 0,
        ProcFilter::Pinned => matches!(r.steer, Steer::Pin(_)),
    };
    if !ok_filter {
        return false;
    }
    if needle_lc.is_empty() {
        return true;
    }
    r.name.to_ascii_lowercase().contains(needle_lc) || r.pid.to_string().contains(needle_lc)
}

/// Order rows by total rate (desc). When `frozen`, keep `order` stable: known pids
/// retain their slot, vanished pids drop out, new pids append at the end.
pub fn order_rows(rows: &[ProcessRow], order: &mut Vec<u32>, frozen: bool) -> Vec<ProcessRow> {
    if !frozen || order.is_empty() {
        let mut sorted = rows.to_vec();
        sorted.sort_by(|a, b| (b.rx_bps + b.tx_bps).cmp(&(a.rx_bps + a.tx_bps)).then_with(|| a.name.cmp(&b.name)).then(a.pid.cmp(&b.pid)));
        *order = sorted.iter().map(|r| r.pid).collect();
        return sorted;
    }
    let by_pid: HashMap<u32, &ProcessRow> = rows.iter().map(|r| (r.pid, r)).collect();
    let mut out: Vec<ProcessRow> = order.iter().filter_map(|pid| by_pid.get(pid).map(|r| (*r).clone())).collect();
    let known: HashSet<u32> = order.iter().copied().collect();
    out.extend(rows.iter().filter(|r| !known.contains(&r.pid)).cloned());
    *order = out.iter().map(|r| r.pid).collect();
    out
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, height: f32) {
    let focus = ui.ctx().memory(|m| m.focused().is_some());
    let popup = ui.ctx().memory(|m| m.any_popup_open());

    let ordered_nics = cx.model.ordered_nic_ids();
    let nic_meta: HashMap<NicId, (String, egui::Color32)> = ordered_nics
        .iter()
        .map(|&id| (id, (cx.model.nic_short_name(id), cx.model.nic_color(id))))
        .collect();
    let mut route_options: Vec<(RoutePolicy, String)> = Vec::with_capacity(ordered_nics.len() + 4);
    for opt in [RoutePolicy::AutoSmart, RoutePolicy::AutoEco] {
        route_options.push((opt, opt.label_with(cx.model)));
    }
    for &id in &ordered_nics {
        let opt = RoutePolicy::Pin(id);
        route_options.push((opt, opt.label_with(cx.model)));
    }
    for opt in [RoutePolicy::Bypass, RoutePolicy::BlockAll] {
        route_options.push((opt, opt.label_with(cx.model)));
    }

    let total_count = cx.model.processes.len();
    let all_ordered = order_rows(&cx.model.processes, &mut cx.st.frozen_order, cx.st.sort_frozen);
    let needle = cx.st.proc_search.trim().to_ascii_lowercase();
    let rows: Vec<ProcessRow> = all_ordered
        .into_iter()
        .filter(|r| matches_proc(r, cx.st.proc_filter, &needle))
        .collect();

    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 26.0), Layout::left_to_right(Align::Center), |ui| {
        ui.add(egui::TextEdit::singleline(&mut cx.st.proc_search).hint_text("Search .exe / PID...").desired_width(170.0));
        ui.add_space(4.0);
        for (f, label) in [(ProcFilter::All, "ALL"), (ProcFilter::Active, "ACTIVE"), (ProcFilter::Pinned, "PINNED")] {
            if pill(ui, label, cx.st.proc_filter == f).clicked() {
                cx.st.proc_filter = f;
            }
        }
        ui.add_space(6.0);
        ui.label(RichText::new(format!("{}/{} PROCESSES", rows.len(), total_count)).size(10.5).color(TEXT_FAINT));
        if cx.st.sort_frozen {
            badge(ui, "SORT FROZEN", CYAN);
        }
    });
    ui.add_space(2.0);
    let table_rect = ui.available_rect_before_wrap();
    let hover = ui.rect_contains_pointer(table_rect);
    cx.st.sort_frozen = hover || focus || popup;

    let mut sends: Vec<Request> = Vec::new();
    let mut local_updates: Vec<(u32, Steer, ProcUpstream, u32, u32)> = Vec::new();
    let caps_pending = &mut cx.st.caps_pending;

    egui::ScrollArea::horizontal()
        .id_salt("proc_matrix_hscroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.scope(|ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.x = 4.0;
                TableBuilder::new(ui)
                    .striped(false)
                    .resizable(false)
                    .cell_layout(Layout::left_to_right(Align::Center))
                    .column(Column::remainder().at_least(210.0).clip(true))
                    .column(Column::exact(52.0))
                    .column(Column::exact(78.0))
                    .column(Column::exact(60.0))
                    .column(Column::exact(124.0))
                    .column(Column::exact(112.0))
                    .column(Column::exact(68.0))
                    .column(Column::exact(68.0))
                    .column(Column::exact(120.0))
                    .column(Column::exact(82.0))
                    .column(Column::exact(82.0))
                    .min_scrolled_height(0.0)
                    .max_scroll_height((height - 56.0).max(80.0))
                    .header(20.0, |mut h| {
                        for t in [
                            ".exe",
                            "PID",
                            "FLOWS",
                            "NIC",
                            "ROUTE POLICY",
                            "UPSTREAM",
                            "RX CAP",
                            "TX CAP",
                            "↓ / ↑ RATE",
                            "UNMET",
                            "METER",
                        ] {
                            h.col(|ui| {
                                ui.label(RichText::new(t).size(9.5).color(TEXT_FAINT));
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(24.0, rows.len(), |mut row| {
                            let r = &rows[row.index()];
                            let mut rp = RoutePolicy::from_steer(r.steer);
                            let mut up = r.upstream;
                            let (mut rx_cap, mut tx_cap) = caps_pending.get(&r.pid).copied().unwrap_or((r.rx_cap_kbps, r.tx_cap_kbps));
                            let mut commit = false;
                            row.col(|ui| {
                                ui.label(RichText::new(&r.name).size(11.5)).on_hover_text(&r.name);
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(r.pid.to_string()).size(10.5).color(TEXT_DIM));
                            });
                            row.col(|ui| {
                                let flows_text = if r.connections > 0 {
                                    format!("{} active", r.connections)
                                } else {
                                    "—".to_owned()
                                };
                                let col = if r.connections > 0 { TEXT_DIM } else { TEXT_FAINT };
                                ui.label(RichText::new(flows_text).size(10.5).color(col));
                            });
                            row.col(|ui| match (r.steer, r.active_nic) {
                                (Steer::Block, _) => {
                                    badge(ui, "BLOCK", RED);
                                }
                                (_, Some(n)) => {
                                    if let Some((short, col)) = nic_meta.get(&n) {
                                        badge(ui, short, *col);
                                    } else {
                                        badge(ui, &format!("NIC{}", n.0), TEXT_DIM);
                                    }
                                }
                                _ => {
                                    ui.label(RichText::new("—").color(TEXT_FAINT));
                                }
                            });
                            row.col(|ui| {
                                let rp_label = route_options
                                    .iter()
                                    .find(|(opt, _)| *opt == rp)
                                    .map(|(_, l)| l.clone())
                                    .unwrap_or_else(|| match rp {
                                        RoutePolicy::Pin(id) => format!("Pin NIC {}", id.0),
                                        _ => "AutoSmart".to_owned(),
                                    });
                                egui::ComboBox::from_id_salt(("route", r.pid)).width(116.0).selected_text(rp_label).show_ui(ui, |ui| {
                                    for (opt, lbl) in &route_options {
                                        if ui.selectable_value(&mut rp, *opt, lbl).changed() {
                                            commit = true;
                                        }
                                    }
                                });
                            });
                            row.col(|ui| {
                                egui::ComboBox::from_id_salt(("upstream", r.pid)).width(104.0).selected_text(upstream_label(up)).show_ui(ui, |ui| {
                                    for opt in [ProcUpstream::Inherit, ProcUpstream::Direct, ProcUpstream::Proxy] {
                                        if ui.selectable_value(&mut up, opt, upstream_label(opt)).changed() {
                                            commit = true;
                                        }
                                    }
                                });
                            });
                            let mut cap_edit = false;
                            for v in [&mut rx_cap, &mut tx_cap] {
                                row.col(|ui| {
                                    let resp = ui.add(egui::DragValue::new(v).range(0..=10_000_000).speed(16.0));
                                    if resp.changed() {
                                        cap_edit = true;
                                    }
                                    if resp.drag_stopped() || resp.lost_focus() {
                                        commit = true;
                                    }
                                });
                            }
                            row.col(|ui| {
                                ui.label(RichText::new(format!("↓{} ", fmt_short(r.rx_bps))).size(11.0).color(TEXT));
                                ui.label(RichText::new(format!("↑{}", fmt_short(r.tx_bps))).size(11.0).color(TEXT_DIM));
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(fmt_short(r.unmetered_bytes)).size(10.5).color(CYAN));
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(fmt_short(r.metered_bytes)).size(10.5).color(AMBER));
                            });
                            if cap_edit {
                                caps_pending.insert(r.pid, (rx_cap, tx_cap));
                            }
                            if commit {
                                caps_pending.remove(&r.pid);
                                local_updates.push((r.pid, rp.to_steer(), up, rx_cap, tx_cap));
                                sends.push(Request::SetProcessControl { exe: r.name.clone(), steer: rp.to_steer(), upstream: up, rx_cap_kbps: rx_cap, tx_cap_kbps: tx_cap });
                            }
                        });
                    });
            });
        });

    // Optimistic local update so combos do not snap back before the next daemon push.
    for (pid, steer, up, rx, tx) in local_updates {
        if let Some(r) = cx.model.processes.iter_mut().find(|r| r.pid == pid) {
            r.steer = steer;
            r.upstream = up;
            r.rx_cap_kbps = rx;
            r.tx_cap_kbps = tx;
        }
    }
    for s in sends {
        cx.tp.send(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(pid: u32, rx: u64) -> ProcessRow {
        ProcessRow {
            pid,
            name: format!("p{pid}.exe"),
            tx_bps: 0,
            rx_bps: rx,
            connections: 1,
            steer: Steer::Auto,
            upstream: ProcUpstream::Inherit,
            active_nic: None,
            rx_cap_kbps: 0,
            tx_cap_kbps: 0,
            unmetered_bytes: 0,
            metered_bytes: 0,
        }
    }

    #[test]
    fn sorts_by_rate_when_live() {
        let mut order = vec![];
        let out = order_rows(&[row(1, 10), row(2, 30), row(3, 20)], &mut order, false);
        assert_eq!(out.iter().map(|r| r.pid).collect::<Vec<_>>(), vec![2, 3, 1]);
        assert_eq!(order, vec![2, 3, 1]);
    }

    #[test]
    fn frozen_keeps_order_but_updates_values() {
        let mut order = vec![2, 3, 1];
        let out = order_rows(&[row(1, 999), row(2, 1), row(3, 2), row(4, 5)], &mut order, true);
        assert_eq!(out.iter().map(|r| r.pid).collect::<Vec<_>>(), vec![2, 3, 1, 4]);
        assert_eq!(out[2].rx_bps, 999);
        // A vanished pid is dropped without disturbing the others.
        let out = order_rows(&[row(3, 2), row(4, 5)], &mut order, true);
        assert_eq!(out.iter().map(|r| r.pid).collect::<Vec<_>>(), vec![3, 4]);
    }

    #[test]
    fn filter_processes() {
        let mut r1 = row(101, 500);
        r1.name = "chrome.exe".into();
        let mut r2 = row(202, 0);
        r2.name = "idle.exe".into();
        r2.steer = Steer::Pin(NicId(3));

        assert!(matches_proc(&r1, ProcFilter::All, ""));
        assert!(matches_proc(&r1, ProcFilter::Active, "chrom"));
        assert!(!matches_proc(&r2, ProcFilter::Active, ""));
        assert!(matches_proc(&r2, ProcFilter::Pinned, "202"));
        assert!(!matches_proc(&r1, ProcFilter::Pinned, ""));
    }
}
