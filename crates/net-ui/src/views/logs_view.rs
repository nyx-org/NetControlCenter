//! Tab 3: virtualized live routing log (5,000-entry ring) with filters and JSONL export.

use super::Cx;
use crate::theme::{RED, TEXT, TEXT_DIM, TEXT_FAINT};
use crate::util::fmt_clock;
use crate::widgets::pill;
use eframe::egui::{self, Align, Layout, RichText};
use egui_extras::{Column, TableBuilder};
use shared_proto::policy::NicId;
use shared_proto::telemetry::{LogCategory, LogLevel, RouteLogEntry};
use std::collections::HashMap;
use std::io::Write;

const FILTERS: [(Option<LogCategory>, &str); 6] = [
    (None, "ALL"),
    (Some(LogCategory::Steer), "STEER"),
    (Some(LogCategory::Failover), "FAILOVER"),
    (Some(LogCategory::Shape), "SHAPE"),
    (Some(LogCategory::Upstream), "UPSTREAM"),
    (Some(LogCategory::Error), "ERROR"),
];

pub fn matches(e: &RouteLogEntry, filter: Option<LogCategory>, needle_lc: &str) -> bool {
    if filter.is_some_and(|f| f != e.category) {
        return false;
    }
    if needle_lc.is_empty() {
        return true;
    }
    [e.process.as_str(), e.remote.as_str(), e.decision.as_str(), e.category.label()].iter().any(|s| s.to_ascii_lowercase().contains(needle_lc))
}

/// Serialise entries as JSON Lines.
pub fn write_jsonl<'a>(out: &mut impl Write, entries: impl Iterator<Item = &'a RouteLogEntry>) -> std::io::Result<usize> {
    let mut n = 0;
    for e in entries {
        let line = serde_json::to_string(&JsonEntry::from(e)).map_err(std::io::Error::other)?;
        out.write_all(line.as_bytes())?;
        out.write_all(b"\n")?;
        n += 1;
    }
    out.flush()?;
    Ok(n)
}

#[derive(serde::Serialize)]
struct JsonEntry<'a> {
    unix_ms: u64,
    level: &'static str,
    category: &'static str,
    pid: u32,
    process: &'a str,
    remote: &'a str,
    decision: &'a str,
    nic: Option<u64>,
}

impl<'a> From<&'a RouteLogEntry> for JsonEntry<'a> {
    fn from(e: &'a RouteLogEntry) -> Self {
        Self {
            unix_ms: e.unix_ms,
            level: match e.level {
                LogLevel::Info => "info",
                LogLevel::Warn => "warn",
                LogLevel::Alert => "alert",
            },
            category: e.category.label(),
            pid: e.pid,
            process: &e.process,
            remote: &e.remote,
            decision: &e.decision,
            nic: e.nic.map(|n| n.0),
        }
    }
}

fn export(cx: &mut Cx, needle: &str) {
    let dir = std::env::var("USERPROFILE").ok().map(|p| std::path::PathBuf::from(p).join("Documents")).filter(|p| p.is_dir()).unwrap_or_else(|| std::path::PathBuf::from("."));
    let path = dir.join(format!("ncc-routing-log-{}.jsonl", crate::util::now_ms()));
    let result = std::fs::File::create(&path).and_then(|f| {
        let mut w = std::io::BufWriter::new(f);
        write_jsonl(&mut w, cx.model.logs.iter().filter(|e| matches(e, cx.st.log_filter, needle)))
    });
    match result {
        Ok(n) => cx.st.flash(format!("exported {n} entries → {}", path.display())),
        Err(e) => cx.st.flash(format!("export failed: {e}")),
    }
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, height: f32) {
    ui.set_width(ui.available_width());
    let needle = cx.st.log_search.to_ascii_lowercase();
    ui.horizontal(|ui| {
        for (f, label) in FILTERS {
            if pill(ui, label, cx.st.log_filter == f).clicked() {
                cx.st.log_filter = f;
            }
        }
        ui.add_space(6.0);
        ui.add(egui::TextEdit::singleline(&mut cx.st.log_search).hint_text("search…").desired_width(130.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.button("Export JSONL").clicked() {
                export(cx, &needle);
            }
            let label = if cx.st.log_follow { "AUTO-SCROLL: ON" } else { "AUTO-SCROLL: PAUSED ▸ resume" };
            if pill(ui, label, cx.st.log_follow).clicked() {
                cx.st.log_follow = !cx.st.log_follow;
            }
        });
    });
    ui.add_space(4.0);

    let filter = cx.st.log_filter;
    let idx: Vec<usize> = cx.model.logs.iter().enumerate().filter(|(_, e)| matches(e, filter, &needle)).map(|(i, _)| i).collect();
    ui.label(RichText::new(format!("{} / {} entries (ring {})", idx.len(), cx.model.logs.len(), crate::model::LOG_CAP)).size(10.0).color(TEXT_FAINT));

    let area = ui.available_rect_before_wrap();
    if cx.st.log_follow && ui.rect_contains_pointer(area) && ui.input(|i| i.raw_scroll_delta.y > 0.0) {
        cx.st.log_follow = false;
    }
    let nic_meta: HashMap<NicId, (String, egui::Color32)> = cx
        .model
        .ordered_nic_ids()
        .into_iter()
        .map(|id| (id, (cx.model.nic_short_name(id), cx.model.nic_color(id))))
        .collect();
    let logs = &cx.model.logs;
    let tz = cx.tz;
    let out = ui
        .scope(|ui| {
            ui.set_width(ui.available_width());
            TableBuilder::new(ui)
                .striped(false)
                .resizable(false)
                .stick_to_bottom(cx.st.log_follow)
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::exact(88.0))
                .column(Column::exact(74.0))
                .column(Column::exact(140.0).clip(true))
                .column(Column::exact(160.0).clip(true))
                .column(Column::remainder().at_least(180.0).clip(true))
                .column(Column::exact(64.0))
                .min_scrolled_height(0.0)
                .max_scroll_height((height - 62.0).max(80.0))
                .header(18.0, |mut h| {
                    for t in ["TIME", "CATEGORY", "PROCESS", "REMOTE", "DECISION", "NIC"] {
                        h.col(|ui| {
                            ui.label(RichText::new(t).size(9.5).color(TEXT_FAINT));
                        });
                    }
                })
                .body(|body| {
                    body.rows(18.0, idx.len(), |mut row| {
                        let Some(e) = idx.get(row.index()).and_then(|&i| logs.get(i)) else { return };
                        let c = match e.level {
                            LogLevel::Info => TEXT,
                            LogLevel::Warn => RED.gamma_multiply(0.7),
                            LogLevel::Alert => RED,
                        };
                        let cat_c = match e.category {
                            LogCategory::Failover | LogCategory::Error => RED,
                            _ => TEXT_DIM,
                        };
                        row.col(|ui| {
                            ui.label(RichText::new(fmt_clock(e.unix_ms, tz)).size(10.5).color(TEXT_DIM));
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(e.category.label()).size(10.0).color(cat_c));
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(format!("{} ({})", e.process, e.pid)).size(10.5).color(c));
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&e.remote).size(10.5).color(c));
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&e.decision).size(10.5).color(c));
                        });
                        row.col(|ui| match e.nic {
                            Some(n) => {
                                if let Some((short, col)) = nic_meta.get(&n) {
                                    ui.label(RichText::new(short).size(10.0).color(*col));
                                } else {
                                    ui.label(RichText::new(format!("NIC{}", n.0)).size(10.0).color(TEXT_DIM));
                                }
                            }
                            None => {
                                ui.label(RichText::new("—").size(10.0).color(TEXT_FAINT));
                            }
                        });
                    });
                })
        })
        .inner;
    // Re-arm follow when the user scrolls back to the bottom.
    let bottom = out.state.offset.y + out.inner_rect.height() >= out.content_size.y - 2.0;
    if bottom && !cx.st.log_follow && !idx.is_empty() {
        cx.st.log_follow = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::WIFI;

    fn e(cat: LogCategory, proc_: &str) -> RouteLogEntry {
        RouteLogEntry { unix_ms: 1, level: LogLevel::Info, category: cat, pid: 7, process: proc_.into(), remote: "1.2.3.4:443".into(), decision: "flow -> Wi-Fi".into(), nic: Some(WIFI) }
    }

    #[test]
    fn filter_and_search() {
        let a = e(LogCategory::Steer, "chrome.exe");
        assert!(matches(&a, None, ""));
        assert!(matches(&a, Some(LogCategory::Steer), "chrome"));
        assert!(!matches(&a, Some(LogCategory::Error), ""));
        assert!(!matches(&a, None, "firefox"));
        assert!(matches(&a, None, "1.2.3.4"));
        assert!(matches(&a, None, "steer"));
    }

    #[test]
    fn jsonl_export_lines() {
        let list = [e(LogCategory::Steer, "a.exe"), e(LogCategory::Error, "b.exe")];
        let mut buf = Vec::new();
        let n = write_jsonl(&mut buf, list.iter()).unwrap();
        assert_eq!(n, 2);
        let text = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let v: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(v["category"], "ERROR");
        assert_eq!(v["process"], "b.exe");
        assert_eq!(v["nic"], 1);
    }
}
