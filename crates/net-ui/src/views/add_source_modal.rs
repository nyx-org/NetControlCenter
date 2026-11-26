//! Host Adapter Discovery modal for adding any discovered OS NIC to the active pool.

use super::Cx;
use crate::state::RoutingEngineDraft;
use crate::theme::{self, AMBER, CANVAS, CYAN, GREEN, SURFACE, TEXT, TEXT_DIM, TEXT_FAINT};
use crate::widgets::badge;
use eframe::egui::{self, vec2, Align, Align2, Frame, Layout, Margin, RichText, Sense, Stroke};
use shared_proto::message::Request;
use shared_proto::policy::{HostAdapterInfo, LinkClass, NicConfig, NicId, NicRole, NicShaping};
use std::collections::HashSet;

pub fn show(ctx: &egui::Context, cx: &mut Cx) {
    if !cx.st.add_source.open {
        return;
    }

    let existing_guids: HashSet<String> = cx
        .model
        .policy
        .nics
        .iter()
        .map(|n| n.adapter_guid.clone())
        .filter(|g| !g.is_empty())
        .collect();
    let existing_names: HashSet<String> = cx
        .model
        .policy
        .nics
        .iter()
        .map(|n| n.name.to_ascii_lowercase())
        .collect();
    let adapters = cx.model.host_adapters.clone();
    let kill_switch_strict = cx.model.policy.kill_switch_strict;
    let next_id_num = cx.model.policy.nics.iter().map(|n| n.id.0).max().unwrap_or(0).max(3) + 1;
    let next_rank = cx
        .model
        .policy
        .nics
        .iter()
        .map(|n| n.priority_rank)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
        .max(1);

    let mut open = cx.st.add_source.open;
    let mut refresh = false;
    let mut to_add: Option<(HostAdapterInfo, String, bool)> = None;

    egui::Window::new("HOST ADAPTER DISCOVERY")
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .default_width(660.0)
        .min_width(540.0)
        .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
        .frame(
            Frame::window(&ctx.style())
                .fill(SURFACE)
                .stroke(Stroke::new(1.0_f32, theme::BORDER_HOT))
                .rounding(theme::rounding())
                .inner_margin(Margin::same(12.0)),
        )
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{} OS network adapters discovered", adapters.len()))
                        .size(11.0)
                        .color(TEXT_DIM),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button(RichText::new("REFRESH").size(10.5).color(CYAN)).clicked() {
                        refresh = true;
                    }
                });
            });
            ui.add_space(4.0);
            ui.separator();
            ui.add_space(6.0);

            if adapters.is_empty() {
                ui.vertical_centered(|ui| {
                    ui.add_space(16.0);
                    ui.label(RichText::new("Scanning host interfaces…").size(11.5).color(TEXT_DIM));
                    ui.add_space(6.0);
                    if ui.button("DISCOVER ADAPTERS").clicked() {
                        refresh = true;
                    }
                    ui.add_space(16.0);
                });
                return;
            }

            egui::ScrollArea::vertical().max_height(420.0).auto_shrink([false, false]).show(ui, |ui| {
                for a in &adapters {
                    let already_added = (!a.adapter_guid.is_empty() && existing_guids.contains(&a.adapter_guid))
                        || existing_names.contains(&a.windows_friendly_name.to_ascii_lowercase());

                    let kind_lc = a.kind_label.to_ascii_lowercase();
                    let kind_col = if kind_lc.contains("usb") || kind_lc.contains("cell") {
                        AMBER
                    } else if kind_lc.contains("wi-fi") || kind_lc.contains("wifi") || kind_lc.contains("eth") {
                        CYAN
                    } else {
                        TEXT_DIM
                    };

                    Frame::none()
                        .fill(CANVAS)
                        .stroke(theme::hairline())
                        .rounding(theme::rounding())
                        .inner_margin(Margin::same(8.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let (dot, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                                ui.painter().circle_filled(dot.center(), 4.0, if a.is_up { GREEN } else { TEXT_FAINT });
                                ui.label(
                                    RichText::new(&a.windows_friendly_name)
                                        .size(12.0)
                                        .color(if a.is_up { TEXT } else { TEXT_DIM })
                                        .strong(),
                                );
                                badge(ui, &a.kind_label.to_ascii_uppercase(), kind_col);
                                ui.label(
                                    RichText::new(if a.is_up { "UP" } else { "DISCONNECTED" })
                                        .size(10.0)
                                        .color(if a.is_up { GREEN } else { TEXT_FAINT }),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let spd = if a.link_speed_mbps > 0 {
                                        format!("{} Mbps", a.link_speed_mbps)
                                    } else {
                                        "No link".into()
                                    };
                                    ui.label(RichText::new(spd).size(10.5).color(TEXT_DIM));
                                });
                            });

                            ui.label(RichText::new(&a.hardware_description).size(10.5).color(TEXT_DIM));
                            ui.label(
                                RichText::new(format!(
                                    "if#{} · IPv4 {} · GW {} · MAC {}",
                                    a.if_index,
                                    a.ipv4_string(),
                                    a.gateway_string(),
                                    a.mac_address
                                ))
                                .size(10.0)
                                .color(TEXT_FAINT),
                            );

                            ui.add_space(4.0);
                            if already_added {
                                badge(ui, "ADDED TO POOL", GREEN);
                            } else {
                                let alias_entry = cx
                                    .st
                                    .add_source
                                    .alias_inputs
                                    .entry(a.adapter_guid.clone())
                                    .or_insert_with(|| a.windows_friendly_name.clone());
                                let metered_entry = cx
                                    .st
                                    .add_source
                                    .metered_flags
                                    .entry(a.adapter_guid.clone())
                                    .or_insert_with(|| kind_lc.contains("usb") || kind_lc.contains("cell"));

                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("Alias").size(10.0).color(TEXT_FAINT));
                                    ui.add(
                                        egui::TextEdit::singleline(alias_entry)
                                            .hint_text("Custom alias...")
                                            .desired_width(210.0),
                                    );
                                    ui.checkbox(metered_entry, "Metered");
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let btn = egui::Button::new(RichText::new("+ ADD").size(10.5).color(CYAN))
                                            .stroke(Stroke::new(1.0_f32, CYAN.gamma_multiply(0.6)));
                                        if ui.add(btn).clicked() {
                                            to_add = Some((a.clone(), alias_entry.clone(), *metered_entry));
                                        }
                                    });
                                });
                            }
                        });
                    ui.add_space(6.0);
                }
            });
        });

    cx.st.add_source.open = open;

    if refresh {
        cx.tp.send(Request::DiscoverHostAdapters);
        cx.st.flash("refreshing host adapters...");
    }

    if let Some((a, alias, metered)) = to_add {
        let custom_alias = if alias.trim().is_empty() {
            a.windows_friendly_name.clone()
        } else {
            alias.trim().to_owned()
        };
        let cfg = NicConfig {
            id: NicId(next_id_num),
            name: a.windows_friendly_name.clone(),
            custom_alias: custom_alias.clone(),
            adapter_guid: a.adapter_guid.clone(),
            probe_wan_target: "1.1.1.1".to_owned(),
            kill_switch_strict,
            priority_rank: next_rank,
            lb_weight: 25,
            is_metered: metered,
            enabled: true,
            class: if metered { LinkClass::Metered } else { LinkClass::Unmetered },
            role: if metered { NicRole::Backup } else { NicRole::Spillover },
            spillover_kbps: 0,
            shaping: NicShaping::default(),
        };
        cx.tp.send(Request::AddNicSource(cfg.clone()));
        cx.model.policy.nics.push(cfg);
        if !cx.st.routing.dirty {
            cx.st.routing = RoutingEngineDraft::from_policy(&cx.model.policy);
        }
        cx.st.flash(format!("added source '{custom_alias}'"));
    }
}
