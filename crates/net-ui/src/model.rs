//! Client-side model: everything the views render, fed only by `shared-proto` messages.

use crate::theme;
use eframe::egui::Color32;
use shared_proto::inspector::{AdapterInfo, MediaKind, ProbeKind, ProbeResult};
use shared_proto::message::{Event, Response};
use shared_proto::policy::{HostAdapterInfo, NicId, NicPolicy, PolicySet, Steer};
use shared_proto::telemetry::{ConnState, NicSample, NicSteeringRole, ProcessRow, RouteLogEntry, SparklineMarker, TelemetryTick};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::Instant;

/// Well-known NIC ids used by the mock simulator and default seeding.
pub const WIFI: NicId = NicId(1);
pub const USB: NicId = NicId(2);
pub const ETH: NicId = NicId(3);

pub const LOG_CAP: usize = 5000;
pub const HIST_CAP: usize = 800;
pub const LAT_CAP: usize = 40;
pub const MARKER_CAP: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkState {
    Connecting,
    Up,
    Down(String),
}

/// Everything the transport task can deliver to the UI thread.
#[derive(Debug, Clone)]
pub enum Inbound {
    Event(Event),
    Response(Response),
    Link(LinkState),
}

#[derive(Debug, Clone)]
pub struct HistPoint {
    pub unix_ms: u64,
    pub per_nic_bps: Vec<(NicId, u64)>,
}

impl HistPoint {
    pub fn bps_for(&self, nic: NicId) -> u64 {
        self.per_nic_bps.iter().find(|(id, _)| *id == nic).map(|(_, bps)| *bps).unwrap_or(0)
    }

    pub fn max_bps(&self) -> u64 {
        self.per_nic_bps.iter().map(|(_, bps)| *bps).max().unwrap_or(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Healthy,
    Degraded,
    Down,
}

pub fn health(s: &NicSample) -> Health {
    if !s.up || s.steering_role == NicSteeringRole::Offline {
        Health::Down
    } else if s.steering_role == NicSteeringRole::Degraded
        || s.wan_rtt_ms.or(s.latency_ms).is_some_and(|l| l > 150.0)
        || s.loss_pct > 3.0
    {
        Health::Degraded
    } else {
        Health::Healthy
    }
}

/// UI-facing route policy names mapped onto the protocol's [`Steer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePolicy {
    AutoSmart,
    AutoEco,
    Pin(NicId),
    Bypass,
    BlockAll,
}

impl RoutePolicy {
    pub fn from_steer(s: Steer) -> Self {
        match s {
            Steer::Auto => RoutePolicy::AutoSmart,
            Steer::AutoEco => RoutePolicy::AutoEco,
            Steer::Pin(n) => RoutePolicy::Pin(n),
            Steer::Bypass => RoutePolicy::Bypass,
            Steer::Block => RoutePolicy::BlockAll,
        }
    }

    pub fn to_steer(self) -> Steer {
        match self {
            RoutePolicy::AutoSmart => Steer::Auto,
            RoutePolicy::AutoEco => Steer::AutoEco,
            RoutePolicy::Pin(n) => Steer::Pin(n),
            RoutePolicy::Bypass => Steer::Bypass,
            RoutePolicy::BlockAll => Steer::Block,
        }
    }

    pub fn label_with(self, model: &Model) -> String {
        match self {
            RoutePolicy::AutoSmart => "AutoSmart".to_owned(),
            RoutePolicy::AutoEco => "AutoEco".to_owned(),
            RoutePolicy::Pin(n) => format!("Pin {}", model.nic_short_name(n)),
            RoutePolicy::Bypass => "Bypass".to_owned(),
            RoutePolicy::BlockAll => "BlockAll".to_owned(),
        }
    }
}

pub struct Model {
    pub link: LinkState,
    pub state: ConnState,
    pub latest: Option<TelemetryTick>,
    pub hist: VecDeque<HistPoint>,
    pub lat: HashMap<NicId, VecDeque<f32>>,
    pub logs: VecDeque<RouteLogEntry>,
    pub markers: VecDeque<SparklineMarker>,
    pub processes: Vec<ProcessRow>,
    pub adapters: Vec<AdapterInfo>,
    pub host_adapters: Vec<HostAdapterInfo>,
    pub policy: PolicySet,
    pub probes: HashMap<(NicId, ProbeKind), ProbeResult>,
    pub last_error: Option<String>,
    pub ticks: u64,
    pub last_tick: Option<Instant>,
    pub msg_count: u64,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            link: LinkState::Connecting,
            state: ConnState::Disconnected,
            latest: None,
            hist: VecDeque::new(),
            lat: HashMap::new(),
            logs: VecDeque::new(),
            markers: VecDeque::new(),
            processes: Vec::new(),
            adapters: Vec::new(),
            host_adapters: Vec::new(),
            policy: PolicySet::default(),
            probes: HashMap::new(),
            last_error: None,
            ticks: 0,
            last_tick: None,
            msg_count: 0,
        }
    }
}

fn push_capped<T>(q: &mut VecDeque<T>, v: T, cap: usize) {
    if q.len() >= cap {
        q.pop_front();
    }
    q.push_back(v);
}

impl Model {
    pub fn apply(&mut self, inb: Inbound) {
        self.msg_count += 1;
        match inb {
            Inbound::Link(l) => self.link = l,
            Inbound::Event(e) => self.apply_event(e),
            Inbound::Response(r) => match r {
                Response::Adapters(a) => self.adapters = a,
                Response::HostAdapters(h) => self.host_adapters = h,
                Response::Policy(p) => self.policy = *p,
                Response::Probe(p) => {
                    self.probes.insert((p.nic, p.kind), p);
                }
                Response::Error { code, message } => self.last_error = Some(format!("E{code}: {message}")),
                Response::Ok | Response::Pong { .. } | Response::FlightRecorder { .. } => {}
            },
        }
    }

    fn apply_event(&mut self, e: Event) {
        match e {
            Event::Telemetry(t) => {
                let mut per_nic_bps = Vec::with_capacity(t.nics.len());
                for s in &t.nics {
                    per_nic_bps.push((s.nic, s.rx_bps + s.tx_bps));
                    if let Some(l) = s.wan_rtt_ms.or(s.latency_ms) {
                        push_capped(self.lat.entry(s.nic).or_default(), l, LAT_CAP);
                    }
                }
                for m in &t.markers {
                    let is_dup = self.markers.back().is_some_and(|prev| {
                        prev.recovery == m.recovery
                            && prev.label == m.label
                            && m.unix_ms.saturating_sub(prev.unix_ms) < 1000
                    });
                    if !is_dup {
                        push_capped(&mut self.markers, m.clone(), MARKER_CAP);
                    }
                }
                push_capped(&mut self.hist, HistPoint { unix_ms: t.unix_ms, per_nic_bps }, HIST_CAP);
                self.state = t.state;
                self.ticks += 1;
                self.last_tick = Some(Instant::now());
                self.latest = Some(t);
            }
            Event::Log(l) => {
                push_capped(&mut self.logs, l, LOG_CAP);
            }
            Event::Processes(p) => self.processes = p,
            Event::AdaptersChanged(a) => self.adapters = a,
        }
    }

    fn all_known_nic_ids_by_id(&self) -> Vec<NicId> {
        let mut ids = BTreeSet::new();
        for p in &self.policy.nics {
            ids.insert(p.id.0);
        }
        for a in &self.adapters {
            ids.insert(a.nic.0);
        }
        if let Some(t) = &self.latest {
            for s in &t.nics {
                ids.insert(s.nic.0);
            }
        }
        ids.into_iter().map(NicId).collect()
    }

    pub fn ordered_nic_ids(&self) -> Vec<NicId> {
        let mut ids = if !self.policy.nics.is_empty() {
            let mut list: Vec<NicId> = self.policy.nics.iter().map(|p| p.id).collect();
            list.sort_by_key(|id| id.0);
            list.dedup();
            list
        } else {
            self.all_known_nic_ids_by_id()
        };
        ids.sort_by_key(|id| {
            let rank = self.nic_policy(*id).map(|p| p.priority_rank).unwrap_or(u8::MAX);
            (rank, id.0)
        });
        ids
    }

    pub fn nic_slot(&self, nic: NicId) -> usize {
        self.all_known_nic_ids_by_id().iter().position(|&id| id == nic).unwrap_or(0)
    }

    pub fn nic_color(&self, nic: NicId) -> Color32 {
        theme::nic_color(self.nic_slot(nic))
    }

    pub fn nic_color_name(&self, nic: NicId) -> &'static str {
        theme::nic_color_name(self.nic_slot(nic))
    }

    pub fn nic_display_name(&self, nic: NicId) -> String {
        if let Some(p) = self.nic_policy(nic) {
            if !p.custom_alias.trim().is_empty() {
                return p.custom_alias.clone();
            }
            if !p.name.trim().is_empty() {
                return p.name.clone();
            }
        }
        if let Some(a) = self.adapter(nic).filter(|a| !a.name.trim().is_empty()) {
            return a.name.clone();
        }
        format!("NIC {}", nic.0)
    }

    pub fn nic_short_name(&self, nic: NicId) -> String {
        let name = self.nic_display_name(nic);
        let upper = name.to_ascii_uppercase();
        if upper.contains("WI-FI") || upper.contains("WIFI") {
            return "WIFI".to_owned();
        }
        if upper.contains("USB TETHER") || upper.starts_with("USB") || self.adapter(nic).is_some_and(|a| a.media == MediaKind::UsbTether && !upper.contains("ETHERNET /")) {
            return "USB".to_owned();
        }
        if upper.contains("ETHERNET") || upper.starts_with("ETH") {
            return "ETH".to_owned();
        }
        let compact: String = upper.chars().filter(|c| c.is_ascii_alphanumeric()).take(6).collect();
        if compact.is_empty() { format!("N{}", nic.0) } else { compact }
    }

    pub fn sample(&self, nic: NicId) -> Option<&NicSample> {
        self.latest.as_ref()?.nics.iter().find(|s| s.nic == nic)
    }

    pub fn adapter(&self, nic: NicId) -> Option<&AdapterInfo> {
        self.adapters.iter().find(|a| a.nic == nic)
    }

    pub fn nic_policy(&self, nic: NicId) -> Option<&NicPolicy> {
        self.policy.nics.iter().find(|p| p.id == nic)
    }

    pub fn nic_policy_or_default(&self, nic: NicId) -> NicPolicy {
        use shared_proto::policy::{LinkClass, NicRole, NicShaping};
        if let Some(p) = self.nic_policy(nic) {
            return p.clone();
        }
        let adapter = self.adapter(nic);
        let is_metered = adapter.map(|a| a.class == LinkClass::Metered).unwrap_or(nic == USB);
        let name = adapter.map(|a| a.name.clone()).unwrap_or_else(|| format!("NIC {}", nic.0));
        let next_rank = self.policy.nics.len().saturating_add(1).min(u8::MAX as usize) as u8;
        let rank = if nic == WIFI { 1 } else if nic == ETH { 2 } else if nic == USB { 3 } else { next_rank };
        NicPolicy {
            id: nic,
            name: name.clone(),
            custom_alias: name,
            adapter_guid: String::new(),
            probe_wan_target: "1.1.1.1".to_owned(),
            kill_switch_strict: self.policy.kill_switch_strict,
            priority_rank: rank,
            lb_weight: 50,
            is_metered,
            enabled: true,
            class: if is_metered { LinkClass::Metered } else { LinkClass::Unmetered },
            role: if is_metered { NicRole::Backup } else { NicRole::Primary },
            spillover_kbps: 0,
            shaping: NicShaping::default(),
        }
    }

    /// Mean absolute difference of consecutive RTT samples (RFC 3550-style jitter).
    pub fn jitter_ms(&self, nic: NicId) -> Option<f32> {
        let q = self.lat.get(&nic)?;
        if q.len() < 2 {
            return None;
        }
        let sum: f32 = q.iter().zip(q.iter().skip(1)).map(|(a, b)| (b - a).abs()).sum();
        Some(sum / (q.len() - 1) as f32)
    }

    pub fn daemon_age_ms(&self) -> Option<u128> {
        self.last_tick.map(|t| t.elapsed().as_millis())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_proto::telemetry::{LogCategory, LogLevel};

    fn sample(up: bool, lat: Option<f32>, loss: f32) -> NicSample {
        NicSample {
            nic: WIFI,
            class: shared_proto::policy::LinkClass::Unmetered,
            rx_bps: 0,
            tx_bps: 0,
            rx_total: 0,
            tx_total: 0,
            latency_ms: lat,
            gateway_rtt_ms: lat.map(|v| (v * 0.15).max(1.0)),
            wan_rtt_ms: lat,
            loss_pct: loss,
            up,
            steering_role: if up { NicSteeringRole::ActivePrimary } else { NicSteeringRole::Offline },
        }
    }

    #[test]
    fn health_rules() {
        assert_eq!(health(&sample(true, Some(20.0), 0.0)), Health::Healthy);
        assert_eq!(health(&sample(true, Some(300.0), 0.0)), Health::Degraded);
        assert_eq!(health(&sample(true, Some(20.0), 9.0)), Health::Degraded);
        assert_eq!(health(&sample(false, None, 0.0)), Health::Down);
    }

    #[test]
    fn route_policy_roundtrip() {
        let all = [
            RoutePolicy::AutoSmart,
            RoutePolicy::AutoEco,
            RoutePolicy::Pin(WIFI),
            RoutePolicy::Pin(USB),
            RoutePolicy::Pin(ETH),
            RoutePolicy::Bypass,
            RoutePolicy::BlockAll,
        ];
        for p in all {
            assert_eq!(RoutePolicy::from_steer(p.to_steer()), p);
        }
    }

    #[test]
    fn log_ring_is_bounded() {
        let mut m = Model::default();
        for i in 0..(LOG_CAP as u64 + 100) {
            m.apply(Inbound::Event(Event::Log(RouteLogEntry {
                unix_ms: i,
                level: LogLevel::Info,
                category: LogCategory::Steer,
                pid: 1,
                process: "x.exe".into(),
                remote: "1.1.1.1:443".into(),
                decision: "d".into(),
                nic: None,
            })));
        }
        assert_eq!(m.logs.len(), LOG_CAP);
        assert_eq!(m.logs.front().map(|l| l.unix_ms), Some(100));
    }

    #[test]
    fn jitter_calc() {
        let mut m = Model::default();
        m.lat.insert(WIFI, VecDeque::from(vec![10.0, 20.0, 10.0]));
        assert_eq!(m.jitter_ms(WIFI), Some(10.0));
        assert_eq!(m.jitter_ms(USB), None);
    }

    #[test]
    fn deduplicates_markers_within_one_second() {
        let mut m = Model::default();
        let make_tick = |unix_ms: u64, markers: Vec<SparklineMarker>| {
            Inbound::Event(Event::Telemetry(TelemetryTick {
                unix_ms,
                state: ConnState::Connected,
                nics: Vec::new(),
                markers,
            }))
        };
        let mk = |unix_ms: u64, label: &str, recovery: bool| SparklineMarker {
            unix_ms,
            label: label.to_owned(),
            recovery,
        };

        m.apply(make_tick(1000, vec![mk(1000, "FAILOVER: Wi-Fi -> Ethernet 3", false)]));
        m.apply(make_tick(1500, vec![mk(1500, "FAILOVER: Wi-Fi -> Ethernet 3", false)]));
        m.apply(make_tick(2200, vec![mk(2200, "FAILOVER: Wi-Fi -> Ethernet 3", false)]));
        assert_eq!(m.markers.len(), 2);
        assert_eq!(m.markers[0].unix_ms, 1000);
        assert_eq!(m.markers[1].unix_ms, 2200);
    }
}
