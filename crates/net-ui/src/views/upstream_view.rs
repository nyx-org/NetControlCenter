//! Tab 3: upstream SOCKS5 / WireGuard configuration form.

use super::Cx;
use crate::state::UpMode;
use crate::theme::{self, CANVAS, GREEN, RED, TEXT, TEXT_DIM, TEXT_FAINT};
use crate::widgets::{pill, section};
use crate::wg_conf;
use eframe::egui::{self, Frame, Margin, RichText};
use shared_proto::message::Request;

fn label(ui: &mut egui::Ui, t: &str) {
    ui.label(RichText::new(t).size(10.5).color(TEXT_FAINT));
}

fn text(ui: &mut egui::Ui, v: &mut String, hint: &str, password: bool) -> bool {
    ui.add(
        egui::TextEdit::singleline(v)
            .hint_text(hint)
            .password(password)
            .desired_width(f32::INFINITY),
    )
    .changed()
}

fn card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    Frame::none()
        .fill(CANVAS)
        .stroke(theme::hairline())
        .rounding(theme::rounding())
        .inner_margin(Margin::same(8.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx) {
    let d = &mut cx.st.upstream;
    let mut changed = false;
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            for (m, l) in [
                (UpMode::Direct, "DIRECT"),
                (UpMode::Socks5, "SOCKS5"),
                (UpMode::WireGuard, "WIREGUARD"),
            ] {
                if pill(ui, l, d.mode == m).clicked() {
                    d.mode = m;
                    changed = true;
                }
            }
            ui.add_space(12.0);
            changed |= ui
                .checkbox(&mut d.kill_switch_strict, "Strict Kill-Switch (Block if Tunnel Drops)")
                .changed();
        });
        ui.add_space(6.0);

        match d.mode {
            UpMode::Direct => {
                ui.columns(2, |cols| {
                    cols[0].set_width(cols[0].available_width());
                    card(&mut cols[0], |ui| {
                        section(ui, "DIRECT NIC EGRESS");
                        ui.label(
                            RichText::new("Traffic leaves directly through the selected physical NIC. No upstream proxy or VPN tunnel is wrapped.")
                                .size(11.0)
                                .color(TEXT_DIM),
                        );
                    });
                    cols[1].set_width(cols[1].available_width());
                    card(&mut cols[1], |ui| {
                        section(ui, "KILL-SWITCH & BYPASS POLICY");
                        ui.label(
                            RichText::new("Per-process Bypass rules and WFP port-53 DNS leak protection continue operating normally while Direct mode is active.")
                                .size(11.0)
                                .color(TEXT_FAINT),
                        );
                    });
                });
            }
            UpMode::Socks5 => {
                ui.columns(2, |cols| {
                    cols[0].set_width(cols[0].available_width());
                    card(&mut cols[0], |ui| {
                        section(ui, "SOCKS5 ENDPOINT & AUTH");
                        let col_w = (ui.available_width() * 0.30).max(95.0);
                        egui::Grid::new("socks_form")
                            .num_columns(2)
                            .spacing([12.0, 6.0])
                            .min_col_width(col_w)
                            .show(ui, |ui| {
                                label(ui, "Host");
                                changed |= text(ui, &mut d.s_host, "proxy.example.com or 10.0.0.5", false);
                                ui.end_row();
                                label(ui, "Port");
                                changed |= ui
                                    .add(egui::TextEdit::singleline(&mut d.s_port).desired_width(96.0))
                                    .changed();
                                ui.end_row();
                                label(ui, "Authentication");
                                changed |= ui.checkbox(&mut d.s_auth, "Username / password").changed();
                                ui.end_row();
                                if d.s_auth {
                                    label(ui, "Username");
                                    changed |= text(ui, &mut d.s_user, "", false);
                                    ui.end_row();
                                    label(ui, "Password");
                                    changed |= text(ui, &mut d.s_pass, "", true);
                                    ui.end_row();
                                }
                            });
                    });
                    cols[1].set_width(cols[1].available_width());
                    card(&mut cols[1], |ui| {
                        section(ui, "TRANSPORT & SECURITY");
                        changed |= ui
                            .checkbox(&mut d.s_udp, "UDP ASSOCIATE (needed for QUIC/DNS over proxy)")
                            .changed();
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Credentials are transmitted over the local IPC pipe and DPAPI-sealed on disk by the privileged daemon.")
                                .size(10.5)
                                .color(TEXT_FAINT),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(if d.kill_switch_strict {
                                "Strict Kill-Switch: ON — non-bypass flows drop if SOCKS5 becomes unreachable."
                            } else {
                                "Strict Kill-Switch: OFF — traffic honors per-process fallback rules."
                            })
                            .size(10.5)
                            .color(if d.kill_switch_strict { TEXT } else { TEXT_DIM }),
                        );
                    });
                });
            }
            UpMode::WireGuard => {
                ui.columns(2, |cols| {
                    cols[0].set_width(cols[0].available_width());
                    card(&mut cols[0], |ui| {
                        section(ui, "IMPORT .CONF PROFILE");
                        ui.label(label_rt("Paste a WireGuard .conf to auto-fill:"));
                        ui.add(
                            egui::TextEdit::multiline(&mut d.paste)
                                .desired_rows(7)
                                .desired_width(f32::INFINITY)
                                .font(crate::theme::mono(11.0))
                                .hint_text("[Interface]\nPrivateKey = …\n[Peer]\nPublicKey = …"),
                        );
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if ui.button("PARSE .conf").clicked() {
                                match wg_conf::parse(&d.paste) {
                                    Ok(c) => {
                                        d.wg_private = c.private_key;
                                        d.wg_address = c.address;
                                        if let Some(m) = c.mtu {
                                            d.wg_mtu = m;
                                        }
                                        d.wg_peer_pub = c.peer_public_key;
                                        d.wg_psk = c.preshared_key;
                                        d.wg_endpoint = c.endpoint;
                                        if !c.allowed_ips.is_empty() {
                                            d.wg_allowed = c.allowed_ips;
                                        }
                                        if let Some(k) = c.keepalive {
                                            d.wg_keepalive = k;
                                        }
                                        d.paste.clear(); // do not keep key material in the paste buffer
                                        d.note = Some((true, "configuration imported".into()));
                                        changed = true;
                                    }
                                    Err(e) => d.note = Some((false, e)),
                                }
                            }
                        });
                    });
                    cols[1].set_width(cols[1].available_width());
                    card(&mut cols[1], |ui| {
                        section(ui, "TUNNEL & PEER PARAMETERS");
                        let col_w = (ui.available_width() * 0.30).max(100.0);
                        egui::Grid::new("wg_form")
                            .num_columns(2)
                            .spacing([12.0, 6.0])
                            .min_col_width(col_w)
                            .show(ui, |ui| {
                                label(ui, "Endpoint");
                                changed |= text(ui, &mut d.wg_endpoint, "vpn.example.com:51820", false);
                                ui.end_row();
                                label(ui, "Private key");
                                changed |= text(ui, &mut d.wg_private, "base64", true);
                                ui.end_row();
                                label(ui, "Peer public key");
                                changed |= text(ui, &mut d.wg_peer_pub, "base64", false);
                                ui.end_row();
                                label(ui, "Preshared key");
                                changed |= text(ui, &mut d.wg_psk, "optional", true);
                                ui.end_row();
                                label(ui, "Tunnel address");
                                changed |= text(ui, &mut d.wg_address, "10.8.0.2/32", false);
                                ui.end_row();
                                label(ui, "MTU");
                                changed |= ui.add(egui::DragValue::new(&mut d.wg_mtu).range(576..=1500)).changed();
                                ui.end_row();
                                label(ui, "Allowed IPs");
                                changed |= text(ui, &mut d.wg_allowed, "0.0.0.0/0, ::/0", false);
                                ui.end_row();
                                label(ui, "Keepalive (s)");
                                changed |= ui.add(egui::DragValue::new(&mut d.wg_keepalive).range(0..=600)).changed();
                                ui.end_row();
                            });
                    });
                });
            }
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    d.dirty || changed,
                    egui::Button::new(if d.dirty || changed {
                        "APPLY UPSTREAM *"
                    } else {
                        "APPLY UPSTREAM"
                    }),
                )
                .clicked()
            {
                match d.to_config() {
                    Ok(cfg) => {
                        let mut pol = cx.model.policy.clone();
                        pol.upstream = cfg;
                        pol.kill_switch_strict = d.kill_switch_strict;
                        for n in &mut pol.nics {
                            n.kill_switch_strict = d.kill_switch_strict;
                        }
                        cx.model.policy = pol.clone();
                        d.from_rev = Some(pol.revision);
                        d.dirty = false;
                        changed = false;
                        d.note = Some((true, "upstream submitted to daemon".into()));
                        cx.tp.send(Request::SetPolicy(Box::new(pol)));
                    }
                    Err(e) => d.note = Some((false, e)),
                }
            }
            if let Some((ok, msg)) = &d.note {
                ui.label(RichText::new(msg).size(10.5).color(if *ok { GREEN } else { RED }));
            }
        });
    });
    d.dirty |= changed;
}

fn label_rt(t: &str) -> RichText {
    RichText::new(t).size(10.5).color(TEXT_FAINT)
}
