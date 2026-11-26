//! Tab 2: Multi-WAN Failover, Auto-Recover & Weighted Load Balance configuration.

use super::Cx;
use crate::theme::{self, CANVAS, CYAN, GREEN, RED, TEXT, TEXT_DIM, TEXT_FAINT};
use crate::widgets::section;
use eframe::egui::{self, vec2, Frame, Margin, RichText, Sense};
use shared_proto::message::Request;
use shared_proto::policy::{EngineRoutingMode, LinkClass, LoadBalanceStrategy, NicId};
use std::collections::HashMap;

pub fn show(ui: &mut egui::Ui, cx: &mut Cx) {
    let nic_colors: HashMap<NicId, egui::Color32> = cx
        .model
        .ordered_nic_ids()
        .into_iter()
        .map(|id| (id, cx.model.nic_color(id)))
        .collect();
    let mut changed = false;
    let mut apply_clicked = false;
    let mut reset_clicked = false;
    let mut open_add_modal = false;
    let mut remove_id: Option<NicId> = None;

    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let d = &mut cx.st.routing;
        ui.columns(3, |cols| {
            col_interfaces(&mut cols[0], d, &nic_colors, &mut changed, &mut open_add_modal, &mut remove_id);
            col_failover(&mut cols[1], d, &mut changed);
            col_lb_spillover(&mut cols[2], d, &mut changed);
        });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);

        let dirty = d.dirty || changed;
        ui.horizontal(|ui| {
            let label = if dirty { "APPLY ENGINE CONFIG *" } else { "APPLY ENGINE CONFIG" };
            if ui.add_enabled(dirty, egui::Button::new(RichText::new(label).size(11.0))).clicked() {
                apply_clicked = true;
            }
            if dirty && ui.button(RichText::new("DISCARD DRAFT").size(10.5).color(TEXT_DIM)).clicked() {
                reset_clicked = true;
            }
            if let Some((ok, msg)) = &d.note {
                ui.add_space(6.0);
                ui.label(RichText::new(msg).size(10.5).color(if *ok { GREEN } else { RED }));
            }
        });
    });

    cx.st.routing.dirty |= changed;
    if open_add_modal {
        cx.st.add_source.open = true;
        cx.tp.send(Request::DiscoverHostAdapters);
    }
    if let Some(id) = remove_id {
        cx.st.routing.nics.retain(|n| n.id != id);
        cx.model.policy.nics.retain(|n| n.id != id);
        if cx.st.selected == id {
            if let Some(first) = cx.model.ordered_nic_ids().first().copied() {
                cx.st.selected = first;
            }
        }
        cx.tp.send(Request::RemoveNicSource { id });
        cx.st.flash("source removed from pool");
    }
    if apply_clicked {
        let mut pol = cx.model.policy.clone();
        cx.st.routing.apply_to(&mut pol);
        cx.model.policy = pol.clone();
        cx.st.routing.from_rev = Some(pol.revision);
        cx.st.routing.dirty = false;
        cx.st.routing.note = Some((true, "engine config submitted to daemon".into()));
        cx.st.draft = None;
        cx.tp.send(Request::SetPolicy(Box::new(pol)));
        cx.st.flash("multi-WAN engine configuration applied");
    } else if reset_clicked {
        cx.st.routing = crate::state::RoutingEngineDraft::from_policy(&cx.model.policy);
    }
}

fn col_interfaces(
    ui: &mut egui::Ui,
    d: &mut crate::state::RoutingEngineDraft,
    nic_colors: &HashMap<NicId, egui::Color32>,
    changed: &mut bool,
    open_add_modal: &mut bool,
    remove_id: &mut Option<NicId>,
) {
    ui.set_width(ui.available_width());
    ui.horizontal(|ui| {
        ui.label(RichText::new("INTERFACE PRIORITY & WEIGHTS").size(10.0).color(TEXT_FAINT));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button(RichText::new("+ ADD SOURCE").size(9.5).color(CYAN)).clicked() {
                *open_add_modal = true;
            }
        });
    });
    ui.add_space(2.0);
    if d.nics.is_empty() {
        ui.label(RichText::new("No interfaces reported yet.").size(11.0).color(TEXT_DIM));
        return;
    }
    let total_weight: u32 = d
        .nics
        .iter()
        .filter(|n| n.enabled)
        .map(|n| n.lb_weight.max(1) as u32)
        .sum();
    let mut order: Vec<usize> = (0..d.nics.len()).collect();
    order.sort_by_key(|&i| (d.nics[i].priority_rank, d.nics[i].id.0));

    let mut swap_pair: Option<(usize, usize)> = None;
    for (pos, &idx) in order.iter().enumerate() {
        let col = nic_colors.get(&d.nics[idx].id).copied().unwrap_or(theme::CYAN);
        Frame::none()
            .fill(CANVAS)
            .stroke(theme::hairline())
            .rounding(theme::rounding())
            .inner_margin(Margin::same(6.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (swatch, _) = ui.allocate_exact_size(vec2(8.0, 14.0), Sense::hover());
                    ui.painter().rect_filled(swatch, theme::rounding(), col);
                    let hint = if d.nics[idx].name.trim().is_empty() {
                        format!("NIC {}", d.nics[idx].id.0)
                    } else {
                        d.nics[idx].name.clone()
                    };
                    let alias_w = (ui.available_width() - 155.0).max(90.0);
                    *changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut d.nics[idx].custom_alias)
                                .hint_text(hint)
                                .desired_width(alias_w)
                                .font(theme::mono(11.0)),
                        )
                        .changed();
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("×").color(RED)).small())
                            .on_hover_text("Remove source from active pool")
                            .clicked()
                        {
                            *remove_id = Some(d.nics[idx].id);
                        }
                        *changed |= ui.checkbox(&mut d.nics[idx].enabled, "ON").changed();
                        if ui.add_enabled(pos + 1 < order.len(), egui::Button::new("▼").small()).on_hover_text("Lower priority").clicked() {
                            swap_pair = Some((pos, pos + 1));
                        }
                        if ui.add_enabled(pos > 0, egui::Button::new("▲").small()).on_hover_text("Raise priority").clicked() {
                            swap_pair = Some((pos, pos - 1));
                        }
                    });
                });
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Rank").size(10.0).color(TEXT_FAINT));
                    *changed |= ui
                        .add(egui::DragValue::new(&mut d.nics[idx].priority_rank).range(1..=16).prefix("P"))
                        .changed();
                    ui.add_space(4.0);
                    ui.label(RichText::new("Wt").size(10.0).color(TEXT_FAINT));
                    *changed |= ui
                        .add(egui::DragValue::new(&mut d.nics[idx].lb_weight).range(1..=100))
                        .changed();
                    let share = if d.nics[idx].enabled && total_weight > 0 {
                        (d.nics[idx].lb_weight.max(1) as f32 / total_weight as f32) * 100.0
                    } else {
                        0.0
                    };
                    ui.label(RichText::new(format!("({share:.0}%)")).size(10.0).color(TEXT_DIM));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.checkbox(&mut d.nics[idx].is_metered, "Metered").changed() {
                            d.nics[idx].class = if d.nics[idx].is_metered {
                                LinkClass::Metered
                            } else {
                                LinkClass::Unmetered
                            };
                            *changed = true;
                        }
                    });
                });
            });
        ui.add_space(4.0);
    }

    if let Some((a_pos, b_pos)) = swap_pair {
        let ia = order[a_pos];
        let ib = order[b_pos];
        if d.nics[ia].priority_rank == d.nics[ib].priority_rank {
            for (rank, &idx) in order.iter().enumerate() {
                d.nics[idx].priority_rank = (rank + 1) as u8;
            }
        }
        let ra = d.nics[ia].priority_rank;
        let rb = d.nics[ib].priority_rank;
        d.nics[ia].priority_rank = rb;
        d.nics[ib].priority_rank = ra;
        *changed = true;
    }
}

fn col_failover(ui: &mut egui::Ui, d: &mut crate::state::RoutingEngineDraft, changed: &mut bool) {
    ui.set_width(ui.available_width());
    section(ui, "FAILOVER & AUTO-RECOVER");
    let mw = &mut d.multi_wan;
    Frame::none()
        .fill(CANVAS)
        .stroke(theme::hairline())
        .rounding(theme::rounding())
        .inner_margin(Margin::same(8.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let col_w = (ui.available_width() * 0.44).max(110.0);
            egui::Grid::new("failover_engine_grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .min_col_width(col_w)
                .show(ui, |ui| {
                    ui.label(RichText::new("Probe Interval").size(10.5).color(TEXT_FAINT));
                    *changed |= ui.add(egui::DragValue::new(&mut mw.probe_interval_ms).range(100..=10_000).speed(25.0).suffix(" ms")).changed();
                    ui.end_row();

                    ui.label(RichText::new("Max RTT").size(10.5).color(TEXT_FAINT));
                    *changed |= ui.add(egui::DragValue::new(&mut mw.failover_max_rtt_ms).range(20..=5_000).speed(5.0).suffix(" ms")).changed();
                    ui.end_row();

                    ui.label(RichText::new("Max Loss").size(10.5).color(TEXT_FAINT));
                    *changed |= ui.add(egui::DragValue::new(&mut mw.failover_max_loss_pct).range(1..=100).speed(1.0).suffix(" %")).changed();
                    ui.end_row();

                    ui.label(RichText::new("Fail Threshold").size(10.5).color(TEXT_FAINT));
                    *changed |= ui.add(egui::DragValue::new(&mut mw.failover_consecutive_fails).range(1..=20).suffix(" fails")).changed();
                    ui.end_row();

                    ui.label(RichText::new("TCP RST Flush").size(10.5).color(TEXT_FAINT));
                    *changed |= ui.checkbox(&mut mw.flush_tcp_rst_on_failover, "Flush on failover").changed();
                    ui.end_row();

                    ui.label(RichText::new("Auto-Recover").size(10.5).color(TEXT_FAINT));
                    *changed |= ui.checkbox(&mut mw.auto_recover_enabled, "Enabled").changed();
                    ui.end_row();

                    ui.label(RichText::new("Recover Max RTT").size(10.5).color(TEXT_FAINT));
                    ui.add_enabled_ui(mw.auto_recover_enabled, |ui| {
                        *changed |= ui.add(egui::DragValue::new(&mut mw.recovery_max_rtt_ms).range(10..=2_000).speed(5.0).suffix(" ms")).changed();
                    });
                    ui.end_row();

                    ui.label(RichText::new("Cooldown").size(10.5).color(TEXT_FAINT));
                    ui.add_enabled_ui(mw.auto_recover_enabled, |ui| {
                        *changed |= ui.add(egui::DragValue::new(&mut mw.recovery_cooldown_secs).range(1..=300).speed(1.0).suffix(" s")).changed();
                    });
                    ui.end_row();

                    ui.label(RichText::new("Switchback").size(10.5).color(TEXT_FAINT));
                    ui.add_enabled_ui(mw.auto_recover_enabled, |ui| {
                        *changed |= ui.checkbox(&mut mw.preemptive_switchback, "Preemptive switchback").changed();
                    });
                    ui.end_row();
                });
        });
}

fn col_lb_spillover(ui: &mut egui::Ui, d: &mut crate::state::RoutingEngineDraft, changed: &mut bool) {
    ui.set_width(ui.available_width());
    section(ui, "LOAD BALANCE & SPILLOVER");
    Frame::none()
        .fill(CANVAS)
        .stroke(theme::hairline())
        .rounding(theme::rounding())
        .inner_margin(Margin::same(8.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let col_w = (ui.available_width() * 0.40).max(105.0);
            let combo_w = (ui.available_width() * 0.52).max(130.0);
            egui::Grid::new("lb_spillover_grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .min_col_width(col_w)
                .show(ui, |ui| {
                    ui.label(RichText::new("Routing Mode").size(10.5).color(TEXT_FAINT));
                    egui::ComboBox::from_id_salt("cfg_routing_mode")
                        .width(combo_w)
                        .selected_text(d.routing_mode.label())
                        .show_ui(ui, |ui| {
                            for m in EngineRoutingMode::ALL {
                                *changed |= ui.selectable_value(&mut d.routing_mode, m, m.label()).changed();
                            }
                        });
                    ui.end_row();

                    ui.label(RichText::new("LB Strategy").size(10.5).color(TEXT_FAINT));
                    egui::ComboBox::from_id_salt("cfg_lb_strategy")
                        .width(combo_w)
                        .selected_text(d.lb_strategy.label())
                        .show_ui(ui, |ui| {
                            for s in LoadBalanceStrategy::ALL {
                                *changed |= ui.selectable_value(&mut d.lb_strategy, s, s.label()).changed();
                            }
                        });
                    ui.end_row();

                    ui.label(RichText::new("Spill Trigger").size(10.5).color(TEXT_FAINT));
                    *changed |= ui
                        .add(egui::DragValue::new(&mut d.multi_wan.spillover_trigger_pct).range(10..=100).speed(1.0).suffix(" %"))
                        .changed();
                    ui.end_row();

                    ui.label(RichText::new("Spill Release").size(10.5).color(TEXT_FAINT));
                    *changed |= ui
                        .add(egui::DragValue::new(&mut d.multi_wan.spillover_release_pct).range(5..=100).speed(1.0).suffix(" %"))
                        .changed();
                    ui.end_row();
                });
        });

    if d.multi_wan.spillover_release_pct > d.multi_wan.spillover_trigger_pct {
        d.multi_wan.spillover_release_pct = d.multi_wan.spillover_trigger_pct;
    }

    ui.add_space(6.0);
    Frame::none()
        .fill(CANVAS)
        .stroke(theme::hairline())
        .rounding(theme::rounding())
        .inner_margin(Margin::same(8.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(d.routing_mode.label()).size(10.5).color(TEXT).strong());
            ui.label(RichText::new(d.routing_mode.description()).size(10.0).color(TEXT_DIM));
            ui.add_space(4.0);
            ui.label(RichText::new(d.lb_strategy.label()).size(10.5).color(TEXT).strong());
            ui.label(RichText::new(d.lb_strategy.description()).size(10.0).color(TEXT_DIM));
        });
}
