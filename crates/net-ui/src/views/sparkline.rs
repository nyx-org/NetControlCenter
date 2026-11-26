//! N-series 30-second throughput sparkline (custom painter).

use crate::model::{HistPoint, Model};
use crate::state::SparklineStyle;
use crate::theme::{self, BORDER, GREEN, RED, SURFACE, TEXT, TEXT_DIM, TEXT_FAINT};
use crate::util::fmt_rate;
use eframe::egui::{self, vec2, Align2, Pos2, Rect, Sense, Shape, Stroke, Vec2};

pub const WINDOW_MS: u64 = 30_000;

/// Round `v` up to a 1/2/5 × 10^k "nice" axis maximum (min 64 KB/s).
pub fn nice_max(v: f64) -> f64 {
    let m = v.max(64.0 * 1024.0);
    let mag = 10f64.powf(m.log10().floor());
    let n = m / mag;
    let step = if n <= 1.0 {
        1.0
    } else if n <= 2.0 {
        2.0
    } else if n <= 5.0 {
        5.0
    } else {
        10.0
    };
    step * mag
}

/// Index of the point whose timestamp is closest to `t`.
pub fn nearest(points: &[&HistPoint], t: u64) -> Option<usize> {
    points.iter().enumerate().min_by_key(|(_, p)| p.unix_ms.abs_diff(t)).map(|(i, _)| i)
}

pub fn raw_step_points(raw: &[Pos2]) -> Vec<Pos2> {
    if raw.len() < 2 {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len() * 2);
    out.push(raw[0]);
    for w in raw.windows(2) {
        out.push(Pos2::new(w[1].x, w[0].y));
        out.push(w[1]);
    }
    out
}

pub fn ema_series(raw: &[Pos2], alpha: f32) -> Vec<Pos2> {
    if raw.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut y = raw[0].y;
    out.push(raw[0]);
    for &pt in &raw[1..] {
        y = alpha * pt.y + (1.0 - alpha) * y;
        out.push(Pos2::new(pt.x, y));
    }
    out
}

pub fn catmull_rom_points(raw: &[Pos2], min_y: f32, max_y: f32) -> Vec<Pos2> {
    if raw.len() < 3 {
        return raw.to_vec();
    }
    const SUBSTEPS: usize = 4;
    let mut out = Vec::with_capacity((raw.len() - 1) * SUBSTEPS + 1);
    out.push(raw[0]);
    for i in 0..(raw.len() - 1) {
        let p0 = raw[i.saturating_sub(1)];
        let p1 = raw[i];
        let p2 = raw[i + 1];
        let p3 = raw[(i + 2).min(raw.len() - 1)];
        for s in 1..=SUBSTEPS {
            let t = s as f32 / SUBSTEPS as f32;
            let t2 = t * t;
            let t3 = t2 * t;
            let x = 0.5
                * ((2.0 * p1.x)
                    + (-p0.x + p2.x) * t
                    + (2.0 * p0.x - 5.0 * p1.x + 4.0 * p2.x - p3.x) * t2
                    + (-p0.x + 3.0 * p1.x - 3.0 * p2.x + p3.x) * t3);
            let y = 0.5
                * ((2.0 * p1.y)
                    + (-p0.y + p2.y) * t
                    + (2.0 * p0.y - 5.0 * p1.y + 4.0 * p2.y - p3.y) * t2
                    + (-p0.y + 3.0 * p1.y - 3.0 * p2.y + p3.y) * t3);
            out.push(Pos2::new(x, y.clamp(min_y, max_y)));
        }
    }
    out
}

pub fn show(ui: &mut egui::Ui, model: &Model, style: SparklineStyle, size: Vec2) {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, theme::rounding(), SURFACE);
    p.rect_stroke(rect, theme::rounding(), theme::hairline());
    p.text(
        rect.left_top() + vec2(10.0, 8.0),
        Align2::LEFT_TOP,
        format!("THROUGHPUT · LAST 30 s · {}", style.short_tag()),
        theme::mono(10.0),
        TEXT_FAINT,
    );

    let nics = model.ordered_nic_ids();
    let now = model.hist.back().map(|h| h.unix_ms).unwrap_or(0);
    let t0 = now.saturating_sub(WINDOW_MS);
    let pts: Vec<&HistPoint> = model.hist.iter().filter(|h| h.unix_ms + 600 >= t0).collect();

    // Dynamic right-aligned legend for N active NICs.
    let mut legend_x = rect.right() - 10.0;
    for &nic in nics.iter().rev() {
        let bps = pts.last().map(|h| h.bps_for(nic)).unwrap_or(0);
        let col = model.nic_color(nic);
        let text = format!("{} {}", model.nic_short_name(nic), fmt_rate(bps));
        let galley = p.layout_no_wrap(text, theme::mono(10.0), col);
        let w = galley.size().x;
        if legend_x - w > rect.left() + 215.0 {
            p.galley(Pos2::new(legend_x - w, rect.top() + 8.0), galley, col);
            legend_x -= w + 14.0;
        }
    }

    let plot = Rect::from_min_max(Pos2::new(rect.left() + 66.0, rect.top() + 36.0), Pos2::new(rect.right() - 10.0, rect.bottom() - 18.0));
    let ymax = nice_max(pts.iter().map(|h| h.max_bps()).max().unwrap_or(0) as f64);
    let xf = |t: u64| plot.left() + (t.saturating_sub(t0)) as f32 / WINDOW_MS as f32 * plot.width();
    let yf = |v: u64| plot.bottom() - (v as f64 / ymax).min(1.0) as f32 * plot.height();

    for i in 0..=4 {
        let f = i as f32 / 4.0;
        let y = plot.bottom() - f * plot.height();
        p.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], Stroke::new(1.0_f32, BORDER));
        let align = if i == 4 { Align2::RIGHT_TOP } else { Align2::RIGHT_CENTER };
        p.text(Pos2::new(plot.left() - 6.0, y), align, fmt_rate((ymax * f as f64) as u64), theme::mono(9.0), TEXT_FAINT);
    }
    for (s, label) in [(0u64, "-30s"), (15_000, "-15s"), (30_000, "now")] {
        let x = plot.left() + s as f32 / WINDOW_MS as f32 * plot.width();
        let al = if s == 0 { Align2::LEFT_TOP } else if s == WINDOW_MS { Align2::RIGHT_TOP } else { Align2::CENTER_TOP };
        p.text(Pos2::new(x, plot.bottom() + 3.0), al, label, theme::mono(9.0), TEXT_FAINT);
    }

    // Failover / recovery markers.
    for m in model.markers.iter().filter(|m| m.unix_ms >= t0 && m.unix_ms <= now) {
        let x = xf(m.unix_ms);
        let c = if m.recovery { GREEN } else { RED };
        p.line_segment([Pos2::new(x, plot.top()), Pos2::new(x, plot.bottom())], Stroke::new(1.0_f32, c.gamma_multiply(0.85)));
        let txt = if m.label.is_empty() {
            if m.recovery { "RECOVERED" } else { "FAILOVER" }
        } else {
            m.label.as_str()
        };
        let galley = p.layout_no_wrap(txt.to_owned(), theme::mono(8.5), c);
        let pad = vec2(5.0, 2.0);
        let bw = galley.size().x + pad.x * 2.0;
        let bh = galley.size().y + pad.y * 2.0;
        let bx = if m.recovery {
            (x - bw - 3.0).max(plot.left() + 2.0)
        } else {
            (x + 3.0).min(plot.right() - bw - 2.0)
        };
        let badge_rect = Rect::from_min_size(Pos2::new(bx, plot.top() + 2.0), vec2(bw, bh));
        p.rect_filled(badge_rect, theme::rounding(), theme::ELEVATED.gamma_multiply(0.92));
        p.rect_stroke(badge_rect, theme::rounding(), Stroke::new(1.0_f32, c.gamma_multiply(0.65)));
        p.galley(badge_rect.min + pad, galley, c);
    }

    // Series (one colored polyline per NIC using the chosen curve smoothing style).
    if pts.len() >= 2 && !nics.is_empty() {
        for &nic in &nics {
            let col = model.nic_color(nic);
            let raw: Vec<Pos2> = pts.iter().map(|h| Pos2::new(xf(h.unix_ms), yf(h.bps_for(nic)))).collect();
            let shaped = match style {
                SparklineStyle::RawStep => raw_step_points(&raw),
                SparklineStyle::EmaDamped => ema_series(&raw, 0.35),
                SparklineStyle::SmoothSpline => catmull_rom_points(&raw, plot.top(), plot.bottom()),
            };
            p.add(Shape::line(shaped, Stroke::new(1.5_f32, col)));
        }
    } else {
        p.text(plot.center(), Align2::CENTER_CENTER, "waiting for telemetry…", theme::mono(10.5), TEXT_DIM);
    }

    // Hover crosshair.
    if let Some(pos) = resp.hover_pos().filter(|pos| plot.contains(*pos)) {
        p.line_segment([Pos2::new(pos.x, plot.top()), Pos2::new(pos.x, plot.bottom())], Stroke::new(1.0_f32, TEXT_DIM));
        let t = t0 + ((pos.x - plot.left()) / plot.width() * WINDOW_MS as f32) as u64;
        if let Some(h) = nearest(&pts, t).map(|i| pts[i]) {
            let mut parts = vec![format!("-{:.1}s", now.saturating_sub(h.unix_ms) as f32 / 1000.0)];
            for &nic in &nics {
                let bps = h.bps_for(nic);
                p.circle_filled(Pos2::new(xf(h.unix_ms), yf(bps)), 3.0, model.nic_color(nic));
                parts.push(format!("{} {}", model.nic_short_name(nic), fmt_rate(bps)));
            }
            let text = parts.join("   ");
            let galley = p.layout_no_wrap(text, theme::mono(10.0), TEXT);
            let w = galley.size().x + 12.0;
            let x = (pos.x + 10.0).min(plot.right() - w).max(plot.left());
            let r = Rect::from_min_size(Pos2::new(x, plot.top() + 14.0), vec2(w, galley.size().y + 6.0));
            p.rect_filled(r, theme::rounding(), theme::ELEVATED);
            p.rect_stroke(r, theme::rounding(), Stroke::new(1.0_f32, theme::BORDER_HOT));
            p.galley(r.min + vec2(6.0, 3.0), galley, TEXT);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn axis_is_nice() {
        assert_eq!(nice_max(0.0), 100_000.0);
        assert_eq!(nice_max(3_000_000.0), 5_000_000.0);
        assert_eq!(nice_max(12_000_000.0), 20_000_000.0);
        assert_eq!(nice_max(1_000_000.0), 1_000_000.0);
    }

    #[test]
    fn nearest_point() {
        let a = HistPoint { unix_ms: 100, per_nic_bps: vec![] };
        let b = HistPoint { unix_ms: 400, per_nic_bps: vec![] };
        let v = vec![&a, &b];
        assert_eq!(nearest(&v, 330), Some(1));
        assert_eq!(nearest(&v, 120), Some(0));
        assert_eq!(nearest(&[], 1), None);
    }

    #[test]
    fn smoothing_curves_preserve_bounds() {
        let raw = [Pos2::new(0.0, 100.0), Pos2::new(10.0, 20.0), Pos2::new(20.0, 100.0)];
        let step = raw_step_points(&raw);
        assert_eq!(step.len(), 5);
        assert_eq!(step[1], Pos2::new(10.0, 100.0));

        let ema = ema_series(&raw, 0.35);
        assert_eq!(ema.len(), 3);
        assert!(ema[1].y > 20.0 && ema[1].y < 100.0);

        let spline = catmull_rom_points(&raw, 15.0, 105.0);
        assert!(spline.len() > raw.len());
        assert!(spline.iter().all(|p| p.y >= 15.0 && p.y <= 105.0));
    }
}
