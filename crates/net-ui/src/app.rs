//! Application shell: pumps transport messages into the model and draws the views.

use crate::model::{Inbound, Model};
use crate::state::{NicDraft, RoutingEngineDraft, UiState, UpstreamDraft};
use crate::theme;
use crate::transport::Transport;
use crate::util::local_offset_secs;
use crate::views::{self, Cx};
use eframe::egui;
use shared_proto::message::Response;
use std::time::Duration;

pub struct App {
    model: Model,
    st: UiState,
    tp: Transport,
    tz: i64,
    base_ppp: Option<f32>,
    applied_scale: f32,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, mock: bool) -> std::io::Result<Self> {
        theme::apply(&cc.egui_ctx);
        let tp = crate::transport::spawn(mock, cc.egui_ctx.clone())?;
        Ok(Self {
            model: Model::default(),
            st: UiState::default(),
            tp,
            tz: local_offset_secs(),
            base_ppp: None,
            applied_scale: 1.0,
        })
    }

    fn pump(&mut self) {
        while let Ok(msg) = self.tp.rx.try_recv() {
            if let Inbound::Response(Response::Probe(p)) = &msg {
                self.st.probe_pending.remove(&(p.nic, p.kind));
            }
            self.model.apply(msg);
        }
        if self.model.state != self.st.last_conn_state {
            self.st.last_conn_state = self.model.state;
            self.st.toggle_lock_until = None;
        }
        self.sync_drafts();
    }

    /// Re-seed editable drafts from the authoritative policy when not mid-edit.
    fn sync_drafts(&mut self) {
        let ordered = self.model.ordered_nic_ids();
        if !ordered.is_empty() && !ordered.contains(&self.st.selected) {
            self.st.selected = ordered[0];
        }
        let rev = self.model.policy.revision;
        let need = match &self.st.draft {
            None => true,
            Some(d) => d.nic != self.st.selected || (!d.dirty && d.from_rev != rev),
        };
        if need {
            self.st.draft = Some(NicDraft::from_policy(&self.model.nic_policy_or_default(self.st.selected), rev));
        }
        let rt = &self.st.routing;
        let need_rt = !rt.dirty && (rt.from_rev != Some(rev) || (rt.nics.is_empty() && !self.model.policy.nics.is_empty()));
        if need_rt {
            let note = rt.note.clone();
            self.st.routing = RoutingEngineDraft::from_policy(&self.model.policy);
            self.st.routing.note = note;
        }
        let up = &self.st.upstream;
        if !up.dirty && up.from_rev != Some(rev) {
            let note = up.note.clone();
            self.st.upstream = UpstreamDraft::from_config(&self.model.policy.upstream, self.model.policy.kill_switch_strict, rev);
            self.st.upstream.note = note;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.pump();
        let base = *self.base_ppp.get_or_insert_with(|| ctx.pixels_per_point());
        if (self.st.ui_scale - self.applied_scale).abs() > f32::EPSILON {
            ctx.set_pixels_per_point(base * self.st.ui_scale);
            self.applied_scale = self.st.ui_scale;
        }
        let mut cx = Cx { model: &mut self.model, st: &mut self.st, tp: &self.tp, tz: self.tz };
        views::menu_bar::handle_shortcuts(ctx, &mut cx);
        views::menu_bar::show(ctx, &mut cx);
        if cx.st.show_ticker {
            views::ticker::show(ctx, &mut cx);
        }
        if cx.st.show_inspector {
            views::left_inspector::show(ctx, &mut cx);
        }
        views::right_canvas::show(ctx, &mut cx);
        views::add_source_modal::show(ctx, &mut cx);
        views::menu_bar::show_help_modal(ctx, &mut cx);
        let repaint_ms = cx.st.telemetry_interval_ms.clamp(100, 1000) as u64;
        ctx.request_repaint_after(Duration::from_millis(repaint_ms));
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        let c = theme::CANVAS;
        [c.r() as f32 / 255.0, c.g() as f32 / 255.0, c.b() as f32 / 255.0, 1.0]
    }
}
