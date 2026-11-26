//! `--mock` simulator: 6-adapter host catalog, dynamic N-WAN sources, dual-hop telemetry, and 3-phase failover/recovery.

use crate::model::{Inbound, LinkState, ETH, USB, WIFI};
use crate::transport::Notifier;
use crate::util::now_ms;
use shared_proto::inspector::{AdapterInfo, MediaKind, ProbeKind, ProbeResult, WifiDetails};
use shared_proto::message::{Event, Request, Response};
use shared_proto::policy::*;
use shared_proto::telemetry::*;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;

const MB: f64 = 1024.0 * 1024.0;
const SPILLOVER_ALPHA: f64 = 0.25;
const SPILLOVER_MIN_HOLD: Duration = Duration::from_secs(2);

const GUID_WIFI: &str = "{A1B2C3D4-1111-4000-8000-000000000001}";
const GUID_USB: &str = "{A1B2C3D4-2222-4000-8000-000000000002}";
const GUID_ETH: &str = "{A1B2C3D4-3333-4000-8000-000000000003}";
const GUID_PCIE_25G: &str = "{A1B2C3D4-4444-4000-8000-000000000004}";
const GUID_DOCK: &str = "{A1B2C3D4-5555-4000-8000-000000000005}";
const GUID_BTPAN: &str = "{A1B2C3D4-6666-4000-8000-000000000006}";

struct LinkSim {
    base_gw_rtt: f32,
    gw_rtt: f32,
    base_wan_rtt: f32,
    wan_rtt: f32,
    loss: f32,
    is_up: bool,
    rx_bps: u64,
    tx_bps: u64,
    rx_total: u64,
    tx_total: u64,
}

impl LinkSim {
    fn new(base_gw_rtt: f32, base_wan_rtt: f32, is_up: bool) -> Self {
        Self {
            base_gw_rtt,
            gw_rtt: base_gw_rtt,
            base_wan_rtt,
            wan_rtt: base_wan_rtt,
            loss: 0.0,
            is_up,
            rx_bps: 0,
            tx_bps: 0,
            rx_total: 0,
            tx_total: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailoverPhase {
    Normal,
    Degraded,
    Recovering { until: Instant },
}

struct MockProc {
    pid: u32,
    name: &'static str,
    weight: f64,
    phase: f64,
    steer: Steer,
    upstream: ProcUpstream,
    rx_cap_kbps: u32,
    tx_cap_kbps: u32,
    rx: f64,
    tx: f64,
    unmetered_bytes: u64,
    metered_bytes: u64,
    nic: Option<NicId>,
}

struct Sim {
    n: Notifier,
    state: ConnState,
    until: Option<Instant>,
    policy: PolicySet,
    procs: Vec<MockProc>,
    adapters: Vec<AdapterInfo>,
    host_adapters: Vec<HostAdapterInfo>,
    links: HashMap<NicId, LinkSim>,
    next_fail: Option<Instant>,
    recover_at: Option<Instant>,
    phase: FailoverPhase,
    sticky_nic: Option<NicId>,
    spillover_active: bool,
    primary_util_ewma: f64,
    spillover_hold_until: Option<Instant>,
    spilled_pids: HashSet<u32>,
    tick_interval_ms: u32,
    sim_time_secs: f64,
    pending_markers: Vec<SparklineMarker>,
    tick_no: u64,
    last_shape_log: Instant,
}

fn rand_secs(lo: u64, hi: u64) -> Duration {
    Duration::from_millis(fastrand::u64(lo * 1000..=hi * 1000))
}

fn host_adapters_catalog() -> Vec<HostAdapterInfo> {
    vec![
        HostAdapterInfo {
            if_index: 12,
            adapter_guid: GUID_WIFI.into(),
            windows_friendly_name: "Wi-Fi".into(),
            hardware_description: "Intel(R) Wi-Fi 6E AX211 160MHz".into(),
            mac_address: "02:00:00:00:00:01".into(),
            ipv4_addr: Some([192, 168, 1, 42]),
            gateway_ipv4: Some([192, 168, 1, 1]),
            link_speed_mbps: 1201,
            is_up: true,
            kind_label: "Wi-Fi".into(),
            is_virtual: false,
        },
        HostAdapterInfo {
            if_index: 21,
            adapter_guid: GUID_USB.into(),
            windows_friendly_name: "Remote NDIS Tether".into(),
            hardware_description: "Remote NDIS based Internet Sharing Device".into(),
            mac_address: "02:1A:11:FA:31:C4".into(),
            ipv4_addr: Some([192, 168, 42, 129]),
            gateway_ipv4: Some([192, 168, 42, 129]),
            link_speed_mbps: 150,
            is_up: true,
            kind_label: "USB Tethering".into(),
            is_virtual: false,
        },
        HostAdapterInfo {
            if_index: 27,
            adapter_guid: GUID_ETH.into(),
            windows_friendly_name: "USB-C GbE Adapter".into(),
            hardware_description: "Realtek USB GbE Family Controller #2".into(),
            mac_address: "00:E0:4C:68:22:9B".into(),
            ipv4_addr: Some([10, 10, 0, 14]),
            gateway_ipv4: Some([10, 10, 0, 1]),
            link_speed_mbps: 1000,
            is_up: true,
            kind_label: "Ethernet".into(),
            is_virtual: false,
        },
        HostAdapterInfo {
            if_index: 34,
            adapter_guid: GUID_PCIE_25G.into(),
            windows_friendly_name: "Realtek PCIe 2.5GbE Ethernet".into(),
            hardware_description: "Realtek Gaming 2.5GbE Family Controller".into(),
            mac_address: "D8:BB:C1:4E:80:12".into(),
            ipv4_addr: Some([172, 16, 8, 55]),
            gateway_ipv4: Some([172, 16, 8, 1]),
            link_speed_mbps: 2500,
            is_up: true,
            kind_label: "Ethernet".into(),
            is_virtual: false,
        },
        HostAdapterInfo {
            if_index: 41,
            adapter_guid: GUID_DOCK.into(),
            windows_friendly_name: "USB-C LAN Dock".into(),
            hardware_description: "ASIX AX88179 USB 3.0 Gigabit Ethernet Adapter".into(),
            mac_address: "00:0E:C6:9A:44:71".into(),
            ipv4_addr: None,
            gateway_ipv4: None,
            link_speed_mbps: 0,
            is_up: false,
            kind_label: "Ethernet".into(),
            is_virtual: false,
        },
        HostAdapterInfo {
            if_index: 48,
            adapter_guid: GUID_BTPAN.into(),
            windows_friendly_name: "Bluetooth PAN".into(),
            hardware_description: "Bluetooth Device (Personal Area Network)".into(),
            mac_address: "02:00:00:00:00:02".into(),
            ipv4_addr: None,
            gateway_ipv4: None,
            link_speed_mbps: 0,
            is_up: false,
            kind_label: "Virtual/Other".into(),
            is_virtual: true,
        },
    ]
}

fn adapters() -> Vec<AdapterInfo> {
    vec![
        AdapterInfo {
            nic: WIFI,
            name: "Wi-Fi".into(),
            description: "Intel(R) Wi-Fi 6E AX211 160MHz".into(),
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            media: MediaKind::Wifi,
            class: LinkClass::Unmetered,
            if_index: 12,
            mtu: 1500,
            link_speed_bps: 1_201_000_000,
            ipv4: vec!["192.168.1.42".into()],
            ipv6: vec!["fe80::6c1e:9aff:fe2b:41d0".into()],
            gateway: Some("192.168.1.1".into()),
            dns: vec!["192.168.1.1".into(), "1.1.1.1".into()],
            wifi: Some(WifiDetails {
                ssid: "Hideout-5G".into(),
                bssid: "A4:2B:B0:7C:11:E8".into(),
                signal_quality: 86,
                rssi_dbm: -52,
                channel: 44,
                rx_rate_kbps: 1_201_000,
                tx_rate_kbps: 960_000,
                phy: "802.11ax".into(),
            }),
        },
        AdapterInfo {
            nic: ETH,
            name: "USB-C GbE Adapter".into(),
            description: "Realtek USB GbE Family Controller #2".into(),
            mac: [0x00, 0xE0, 0x4C, 0x68, 0x22, 0x9B],
            media: MediaKind::Ethernet,
            class: LinkClass::Unmetered,
            if_index: 27,
            mtu: 1500,
            link_speed_bps: 1_000_000_000,
            ipv4: vec!["10.10.0.14".into()],
            ipv6: vec![],
            gateway: Some("10.10.0.1".into()),
            dns: vec!["10.10.0.1".into(), "9.9.9.9".into()],
            wifi: None,
        },
        AdapterInfo {
            nic: USB,
            name: "Remote NDIS Tether".into(),
            description: "Remote NDIS based Internet Sharing Device".into(),
            mac: [0x02, 0x1A, 0x11, 0xFA, 0x31, 0xC4],
            media: MediaKind::UsbTether,
            class: LinkClass::Metered,
            if_index: 21,
            mtu: 1500,
            link_speed_bps: 150_000_000,
            ipv4: vec!["192.168.42.129".into()],
            ipv6: vec![],
            gateway: Some("192.168.42.129".into()),
            dns: vec!["192.168.42.129".into()],
            wifi: None,
        },
    ]
}

fn default_policy() -> PolicySet {
    let mk = |id, name: &str, alias: &str, guid: &str, rank, weight, metered, role| NicPolicy {
        id,
        name: name.to_owned(),
        custom_alias: alias.to_owned(),
        adapter_guid: guid.to_owned(),
        probe_wan_target: "1.1.1.1".to_owned(),
        kill_switch_strict: false,
        priority_rank: rank,
        lb_weight: weight,
        is_metered: metered,
        enabled: true,
        class: if metered { LinkClass::Metered } else { LinkClass::Unmetered },
        role,
        spillover_kbps: if rank > 1 { 4096 } else { 0 },
        shaping: NicShaping::default(),
    };
    PolicySet {
        revision: 1,
        nics: vec![
            mk(WIFI, "Wi-Fi", "Wi-Fi Home", GUID_WIFI, 1, 50, false, NicRole::Primary),
            mk(ETH, "USB-C GbE Adapter", "Ethernet", GUID_ETH, 2, 30, false, NicRole::Spillover),
            mk(USB, "Remote NDIS Tether", "USB Tethering", GUID_USB, 3, 20, true, NicRole::Backup),
        ],
        rules: vec![],
        upstream: UpstreamConfig::None,
        dns_leak_protection: true,
        kill_switch_strict: false,
        routing_mode: EngineRoutingMode::FailoverRecover,
        lb_strategy: LoadBalanceStrategy::StickyIpHash,
        multi_wan: MultiWanConfig::default(),
    }
}

fn procs() -> Vec<MockProc> {
    const LIST: [(&str, f64); 26] = [
        ("chrome.exe", 1.0),
        ("msedge.exe", 0.5),
        ("firefox.exe", 0.4),
        ("steam.exe", 1.6),
        ("steamwebhelper.exe", 0.2),
        ("Discord.exe", 0.15),
        ("Teams.exe", 0.35),
        ("Zoom.exe", 0.45),
        ("OneDrive.exe", 0.6),
        ("Dropbox.exe", 0.3),
        ("qbittorrent.exe", 2.2),
        ("Spotify.exe", 0.18),
        ("Code.exe", 0.12),
        ("git-remote-https.exe", 0.25),
        ("node.exe", 0.2),
        ("docker.exe", 0.3),
        ("svchost.exe", 0.1),
        ("MsMpEng.exe", 0.08),
        ("WindowsUpdate.exe", 0.9),
        ("slack.exe", 0.1),
        ("obs64.exe", 0.7),
        ("vlc.exe", 0.4),
        ("ssh.exe", 0.05),
        ("curl.exe", 0.15),
        ("Notion.exe", 0.06),
        ("explorer.exe", 0.04),
    ];
    LIST.iter()
        .enumerate()
        .map(|(i, (name, w))| MockProc {
            pid: 1200 + (i as u32) * 372 + fastrand::u32(0..300),
            name,
            weight: *w,
            phase: fastrand::f64() * std::f64::consts::TAU,
            steer: if *name == "OneDrive.exe" || *name == "WindowsUpdate.exe" {
                Steer::AutoEco
            } else {
                Steer::Auto
            },
            upstream: ProcUpstream::Inherit,
            rx_cap_kbps: 0,
            tx_cap_kbps: 0,
            rx: 0.0,
            tx: 0.0,
            unmetered_bytes: 0,
            metered_bytes: 0,
            nic: None,
        })
        .collect()
}

pub async fn run(mut cmd: UnboundedReceiver<Request>, n: Notifier) {
    let mut links = HashMap::new();
    links.insert(WIFI, LinkSim::new(2.0, 16.0, true));
    links.insert(ETH, LinkSim::new(1.0, 12.0, true));
    links.insert(USB, LinkSim::new(6.0, 48.0, true));
    let mut sim = Sim {
        n: n.clone(),
        state: ConnState::Disconnected,
        until: None,
        policy: default_policy(),
        procs: procs(),
        adapters: adapters(),
        host_adapters: host_adapters_catalog(),
        links,
        next_fail: None,
        recover_at: None,
        phase: FailoverPhase::Normal,
        sticky_nic: Some(WIFI),
        spillover_active: false,
        primary_util_ewma: 0.0,
        spillover_hold_until: None,
        spilled_pids: HashSet::new(),
        tick_interval_ms: 250,
        sim_time_secs: 0.0,
        pending_markers: Vec::new(),
        tick_no: 0,
        last_shape_log: Instant::now(),
    };
    n.send(Inbound::Link(LinkState::Up));
    n.send(Inbound::Response(Response::Adapters(sim.adapters.clone())));
    n.send(Inbound::Response(Response::HostAdapters(sim.host_adapters.clone())));
    n.send(Inbound::Response(Response::Policy(Box::new(sim.policy.clone()))));
    sim.log(
        LogLevel::Info,
        LogCategory::Upstream,
        0,
        "net-daemon",
        "ipc://mock",
        "mock daemon attached (6-adapter host catalog · 3-NIC multi-WAN)",
        None,
    );
    let mut cur_interval_ms = sim.tick_interval_ms;
    let mut iv = tokio::time::interval(Duration::from_millis(cur_interval_ms as u64));
    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = iv.tick() => sim.tick(),
            c = cmd.recv() => match c {
                Some(r) => {
                    sim.handle(r);
                    if sim.tick_interval_ms != cur_interval_ms {
                        cur_interval_ms = sim.tick_interval_ms;
                        iv = tokio::time::interval(Duration::from_millis(cur_interval_ms as u64));
                        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    }
                }
                None => return,
            },
        }
    }
}

fn parse_mac(mac: &str) -> [u8; 6] {
    let mut out = [0u8; 6];
    for (i, part) in mac.split(':').take(6).enumerate() {
        out[i] = u8::from_str_radix(part, 16).unwrap_or(0);
    }
    out
}

impl Sim {
    #[allow(clippy::too_many_arguments)]
    fn log(&self, level: LogLevel, category: LogCategory, pid: u32, process: &str, remote: &str, decision: &str, nic: Option<NicId>) {
        self.n.send(Inbound::Event(Event::Log(RouteLogEntry {
            unix_ms: now_ms(),
            level,
            category,
            pid,
            process: process.to_owned(),
            remote: remote.to_owned(),
            decision: decision.to_owned(),
            nic,
        })));
    }

    fn nic_name(&self, nic: NicId) -> String {
        self.policy
            .nics
            .iter()
            .find(|p| p.id == nic)
            .map(|p| {
                if !p.custom_alias.trim().is_empty() {
                    p.custom_alias.clone()
                } else {
                    p.name.clone()
                }
            })
            .unwrap_or_else(|| format!("NIC {}", nic.0))
    }

    fn is_healthy(&self, nic: NicId) -> bool {
        let Some(pol) = self.policy.nics.iter().find(|p| p.id == nic) else {
            return false;
        };
        if !pol.enabled {
            return false;
        }
        let Some(l) = self.links.get(&nic) else {
            return false;
        };
        l.is_up
            && l.wan_rtt <= self.policy.multi_wan.failover_max_rtt_ms as f32
            && l.loss <= self.policy.multi_wan.failover_max_loss_pct as f32
    }

    fn handle(&mut self, req: Request) {
        let respond = |s: &Sim, r: Response| {
            s.n.send(Inbound::Response(r));
        };
        match req {
            Request::Ping { nonce } => respond(self, Response::Pong { nonce }),
            Request::Connect => {
                if self.state == ConnState::Disconnected {
                    self.state = ConnState::Connecting;
                    self.until = Some(Instant::now() + Duration::from_millis(1300));
                    self.log(LogLevel::Info, LogCategory::Upstream, 0, "net-daemon", "wintun0", "bringing up Wintun + split-default routes + WFP filters", None);
                }
                respond(self, Response::Ok);
                self.emit_tick();
            }
            Request::Disconnect => {
                if self.state == ConnState::Connected {
                    self.state = ConnState::Disconnecting;
                    self.until = Some(Instant::now() + Duration::from_millis(900));
                    self.log(LogLevel::Info, LogCategory::Upstream, 0, "net-daemon", "wintun0", "tearing down routes and filters", None);
                }
                respond(self, Response::Ok);
                self.emit_tick();
            }
            Request::FlushRoutes => {
                self.state = ConnState::Disconnected;
                self.until = None;
                self.phase = FailoverPhase::Normal;
                self.sticky_nic = None;
                self.log(LogLevel::Alert, LogCategory::Error, 0, "net-watchdog", "0.0.0.0/1,128.0.0.0/1", "EMERGENCY FLUSH: routes and WFP filters purged", None);
                respond(self, Response::Ok);
                self.emit_tick();
            }
            Request::GetPolicy => respond(self, Response::Policy(Box::new(self.policy.clone()))),
            Request::SetPolicy(p) => {
                let mut p = *p;
                p.revision = self.policy.revision + 1;
                for n in &p.nics {
                    self.links.entry(n.id).or_insert_with(|| LinkSim::new(2.0, 20.0, true));
                }
                self.policy = p;
                if self.policy.multi_wan.preemptive_switchback && self.phase == FailoverPhase::Normal {
                    self.sticky_nic = None;
                }
                self.log(
                    LogLevel::Info,
                    LogCategory::Shape,
                    0,
                    "net-daemon",
                    "policy",
                    &format!("policy r{} applied ({})", self.policy.revision, self.policy.routing_mode.label()),
                    None,
                );
                respond(self, Response::Policy(Box::new(self.policy.clone())));
            }
            Request::SetProcessControl { exe, steer, upstream, rx_cap_kbps, tx_cap_kbps } => {
                let mut info = None;
                if let Some(p) = self.procs.iter_mut().find(|p| p.name.eq_ignore_ascii_case(&exe)) {
                    let caps_changed = p.rx_cap_kbps != rx_cap_kbps || p.tx_cap_kbps != tx_cap_kbps;
                    p.steer = steer;
                    p.upstream = upstream;
                    p.rx_cap_kbps = rx_cap_kbps;
                    p.tx_cap_kbps = tx_cap_kbps;
                    info = Some((p.pid, p.name, caps_changed));
                }
                match info {
                    Some((pid, name, caps_changed)) => {
                        let cat = if caps_changed { LogCategory::Shape } else { LogCategory::Steer };
                        self.log(LogLevel::Info, cat, pid, name, "*", &format!("rule set: {steer:?} / {upstream:?} / cap {rx_cap_kbps}↓ {tx_cap_kbps}↑ KB/s"), None);
                        respond(self, Response::Ok);
                    }
                    None => respond(self, Response::Error { code: 404, message: format!("unknown process {exe}") }),
                }
                self.emit_processes();
            }
            Request::ResetStats { nic } => {
                if let Some(l) = self.links.get_mut(&nic) {
                    l.rx_total = 0;
                    l.tx_total = 0;
                }
                let is_metered = self.policy.nics.iter().find(|p| p.id == nic).is_some_and(|p| p.is_metered);
                for p in &mut self.procs {
                    if is_metered {
                        p.metered_bytes = 0;
                    } else {
                        p.unmetered_bytes = 0;
                    }
                }
                self.log(LogLevel::Info, LogCategory::Shape, 0, "net-daemon", "stats", "adapter statistics reset", Some(nic));
                respond(self, Response::Ok);
            }
            Request::ListAdapters => respond(self, Response::Adapters(self.adapters.clone())),
            Request::DiscoverHostAdapters => respond(self, Response::HostAdapters(self.host_adapters.clone())),
            Request::AddNicSource(mut cfg) => {
                if cfg.id.0 == 0 || self.policy.nics.iter().any(|n| n.id == cfg.id) {
                    let next = self.policy.nics.iter().map(|n| n.id.0).max().unwrap_or(0).max(3) + 1;
                    cfg.id = NicId(next);
                }
                let host = self
                    .host_adapters
                    .iter()
                    .find(|h| h.adapter_guid == cfg.adapter_guid)
                    .cloned();
                let (gw_rtt, wan_rtt, is_up) = match host.as_ref() {
                    Some(h) if !h.is_up => (0.0, 0.0, false),
                    Some(h) if h.kind_label.to_ascii_lowercase().contains("usb") => (5.0, 44.0, true),
                    _ => (1.5, 11.0, true),
                };
                self.links.insert(cfg.id, LinkSim::new(gw_rtt, wan_rtt, is_up));
                if let Some(h) = host {
                    let media = match h.kind_label.as_str() {
                        "Wi-Fi" => MediaKind::Wifi,
                        "USB Tethering" => MediaKind::UsbTether,
                        "Ethernet" => MediaKind::Ethernet,
                        _ => MediaKind::Other,
                    };
                    self.adapters.retain(|a| a.nic != cfg.id);
                    self.adapters.push(AdapterInfo {
                        nic: cfg.id,
                        name: h.windows_friendly_name.clone(),
                        description: h.hardware_description.clone(),
                        mac: parse_mac(&h.mac_address),
                        media,
                        class: cfg.class,
                        if_index: h.if_index,
                        mtu: 1500,
                        link_speed_bps: h.link_speed_mbps * 1_000_000,
                        ipv4: h.ipv4_addr.map(|_| vec![h.ipv4_string()]).unwrap_or_default(),
                        ipv6: vec![],
                        gateway: h.gateway_ipv4.map(|_| h.gateway_string()),
                        dns: h.gateway_ipv4.map(|_| vec![h.gateway_string()]).unwrap_or_default(),
                        wifi: None,
                    });
                }
                let display = if cfg.custom_alias.trim().is_empty() {
                    cfg.name.clone()
                } else {
                    cfg.custom_alias.clone()
                };
                let added_id = cfg.id;
                self.policy.nics.retain(|n| n.id != added_id);
                self.policy.nics.push(cfg);
                self.policy.revision += 1;
                self.log(
                    LogLevel::Info,
                    LogCategory::Shape,
                    0,
                    "net-daemon",
                    &display,
                    &format!("added source '{display}' (r{})", self.policy.revision),
                    Some(added_id),
                );
                respond(self, Response::Policy(Box::new(self.policy.clone())));
                self.n.send(Inbound::Event(Event::AdaptersChanged(self.adapters.clone())));
            }
            Request::RemoveNicSource { id } => {
                let removed_name = self.nic_name(id);
                self.policy.nics.retain(|n| n.id != id);
                self.adapters.retain(|a| a.nic != id);
                self.links.remove(&id);
                for p in &mut self.procs {
                    if p.steer == Steer::Pin(id) {
                        p.steer = Steer::Auto;
                    }
                }
                self.policy.revision += 1;
                self.log(
                    LogLevel::Info,
                    LogCategory::Shape,
                    0,
                    "net-daemon",
                    &removed_name,
                    &format!("removed source '{removed_name}' (r{})", self.policy.revision),
                    Some(id),
                );
                respond(self, Response::Policy(Box::new(self.policy.clone())));
                self.n.send(Inbound::Event(Event::AdaptersChanged(self.adapters.clone())));
                self.emit_processes();
            }
            Request::RenameNicSource { id, custom_alias } => {
                let alias = custom_alias.trim().to_owned();
                if let Some(p) = self.policy.nics.iter_mut().find(|n| n.id == id) {
                    p.custom_alias = alias.clone();
                }
                self.policy.revision += 1;
                let shown = self.nic_name(id);
                self.log(
                    LogLevel::Info,
                    LogCategory::Shape,
                    0,
                    "net-daemon",
                    &shown,
                    &format!("renamed source to '{shown}' (r{})", self.policy.revision),
                    Some(id),
                );
                respond(self, Response::Policy(Box::new(self.policy.clone())));
            }
            Request::RunProbe { nic, kind } => {
                let rtt = self.links.get(&nic).map(|l| l.wan_rtt).unwrap_or(20.0);
                let degraded = nic == WIFI && self.phase == FailoverPhase::Degraded;
                let n = self.n.clone();
                tokio::spawn(async move {
                    let secs = if kind == ProbeKind::Latency { 1.6 } else { 4.5 };
                    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
                    n.send(Inbound::Response(Response::Probe(make_probe(nic, kind, rtt, degraded))));
                });
                respond(self, Response::Ok);
            }
            Request::SetTelemetryInterval { interval_ms } => {
                self.tick_interval_ms = interval_ms.clamp(100, 5000);
                self.log(
                    LogLevel::Info,
                    LogCategory::Shape,
                    0,
                    "net-daemon",
                    "telemetry",
                    &format!("telemetry cadence updated to {} ms", self.tick_interval_ms),
                    None,
                );
                respond(self, Response::Ok);
            }
            Request::Subscribe => {
                respond(self, Response::Adapters(self.adapters.clone()));
                respond(self, Response::HostAdapters(self.host_adapters.clone()));
                respond(self, Response::Policy(Box::new(self.policy.clone())));
            }
            Request::DumpFlightRecorder => {
                respond(
                    self,
                    Response::FlightRecorder {
                        count: 0,
                        jsonl: String::new(),
                    },
                );
            }
        }
    }

    fn tick(&mut self) {
        self.tick_no += 1;
        let now = Instant::now();
        self.advance_state(now);
        self.update_links();
        self.update_traffic();
        self.emit_tick();
        if self.tick_no % 4 == 0 {
            self.emit_processes();
        }
        self.chatter();
    }

    fn advance_state(&mut self, now: Instant) {
        match (self.state, self.until) {
            (ConnState::Connecting, Some(t)) if now >= t => {
                self.state = ConnState::Connected;
                self.until = None;
                self.next_fail = Some(now + rand_secs(12, 18));
                self.log(LogLevel::Info, LogCategory::Upstream, 0, "net-daemon", "wintun0", "data plane up: routes installed, WFP DNS guard armed", None);
            }
            (ConnState::Disconnecting, Some(t)) if now >= t => {
                self.state = ConnState::Disconnected;
                self.until = None;
                self.phase = FailoverPhase::Normal;
                self.log(LogLevel::Info, LogCategory::Upstream, 0, "net-daemon", "wintun0", "data plane down; system routing restored", None);
            }
            _ => {}
        }
        if self.state != ConnState::Connected {
            return;
        }
        match self.phase {
            FailoverPhase::Normal if self.next_fail.is_some_and(|t| now >= t) => {
                let wifi_present = self.policy.nics.iter().any(|p| p.id == WIFI && p.enabled);
                if !wifi_present {
                    self.next_fail = Some(now + rand_secs(14, 22));
                    return;
                }
                self.phase = FailoverPhase::Degraded;
                self.next_fail = None;
                self.recover_at = Some(now + rand_secs(7, 11));
                let backup = self
                    .policy
                    .nics
                    .iter()
                    .filter(|p| p.enabled && p.id != WIFI && self.links.get(&p.id).is_some_and(|l| l.is_up))
                    .min_by_key(|p| (p.priority_rank, p.id.0))
                    .map(|p| p.id);
                if let Some(bid) = backup {
                    self.sticky_nic = Some(bid);
                    let wname = self.nic_name(WIFI);
                    let bname = self.nic_name(bid);
                    let rst = if self.policy.multi_wan.flush_tcp_rst_on_failover { " · TCP RST flushed" } else { "" };
                    self.pending_markers.push(SparklineMarker {
                        unix_ms: now_ms(),
                        recovery: false,
                        label: format!("FAILOVER: {wname} -> {bname}"),
                    });
                    self.log(
                        LogLevel::Alert,
                        LogCategory::Failover,
                        0,
                        "net-daemon",
                        &wname,
                        &format!("WAN RTT > {} ms / loss spike; failing over to {bname}{rst}", self.policy.multi_wan.failover_max_rtt_ms),
                        Some(WIFI),
                    );
                }
            }
            FailoverPhase::Degraded if self.policy.multi_wan.auto_recover_enabled && self.recover_at.is_some_and(|t| now >= t) => {
                self.recover_at = None;
                let cooldown = self.policy.multi_wan.recovery_cooldown_secs.clamp(4, 30) as u64;
                self.phase = FailoverPhase::Recovering {
                    until: now + Duration::from_secs(cooldown),
                };
                let wname = self.nic_name(WIFI);
                self.log(
                    LogLevel::Info,
                    LogCategory::Failover,
                    0,
                    "net-daemon",
                    &wname,
                    &format!("{wname} WAN RTT healthy; verifying stability for {cooldown}s cooldown"),
                    Some(WIFI),
                );
            }
            FailoverPhase::Recovering { until } if !self.policy.multi_wan.auto_recover_enabled => {
                let _ = until;
                self.phase = FailoverPhase::Normal;
                self.next_fail = Some(now + rand_secs(16, 24));
            }
            FailoverPhase::Recovering { until } if now >= until => {
                self.phase = FailoverPhase::Normal;
                self.next_fail = Some(now + rand_secs(18, 28));
                let wname = self.nic_name(WIFI);
                let rank = self.policy.nics.iter().find(|p| p.id == WIFI).map(|p| p.priority_rank).unwrap_or(1);
                if self.policy.multi_wan.preemptive_switchback {
                    self.sticky_nic = Some(WIFI);
                    self.pending_markers.push(SparklineMarker {
                        unix_ms: now_ms(),
                        recovery: true,
                        label: format!("RECOVERED: {wname} [P{rank}]"),
                    });
                    self.log(
                        LogLevel::Info,
                        LogCategory::Failover,
                        0,
                        "net-daemon",
                        &wname,
                        &format!("{wname} [P{rank}] stable for cooldown; preemptive switchback complete"),
                        Some(WIFI),
                    );
                } else {
                    self.log(
                        LogLevel::Info,
                        LogCategory::Failover,
                        0,
                        "net-daemon",
                        &wname,
                        &format!("{wname} healthy again (holding current backup link: preemptive switchback off)"),
                        Some(WIFI),
                    );
                }
            }
            _ => {}
        }
    }

    fn update_links(&mut self) {
        let max_rtt = self.policy.multi_wan.failover_max_rtt_ms as f32;
        let max_loss = self.policy.multi_wan.failover_max_loss_pct as f32;
        for (id, link) in &mut self.links {
            if !link.is_up {
                link.gw_rtt = 0.0;
                link.wan_rtt = 0.0;
                link.loss = 100.0;
                continue;
            }
            let (target_gw, target_wan, target_loss) = if *id == WIFI && self.phase == FailoverPhase::Degraded {
                (
                    link.base_gw_rtt + 12.0 + fastrand::f32() * 18.0,
                    max_rtt + 110.0 + fastrand::f32() * 180.0,
                    max_loss + 3.0 + fastrand::f32() * 6.0,
                )
            } else {
                (
                    (link.base_gw_rtt + fastrand::f32() * 1.5 - 0.5).max(0.5),
                    (link.base_wan_rtt + fastrand::f32() * 7.0 - 2.0).max(1.0),
                    fastrand::f32() * 0.2,
                )
            };
            link.gw_rtt += (target_gw - link.gw_rtt) * 0.5;
            link.wan_rtt += (target_wan - link.wan_rtt) * 0.5;
            link.loss += (target_loss - link.loss) * 0.5;
        }
    }

    fn pick_nic(&self, proc_idx: usize, steer: Steer, pid: u32) -> Option<NicId> {
        select_nic(
            &self.policy,
            &self.links,
            self.phase,
            proc_idx,
            steer,
            pid,
            self.tick_no,
            self.sticky_nic,
            self.spillover_active,
            &self.spilled_pids,
        )
    }

    fn update_traffic(&mut self) {
        let now = Instant::now();
        let dt = (self.tick_interval_ms.clamp(100, 5000) as f64) / 1000.0;
        self.sim_time_secs += dt;
        let t = self.sim_time_secs;
        let connected = self.state == ConnState::Connected;

        if connected && self.policy.routing_mode == EngineRoutingMode::BandwidthSpillover {
            let mut enabled: Vec<&NicPolicy> = self.policy.nics.iter().filter(|p| p.enabled && self.is_healthy(p.id)).collect();
            enabled.sort_by_key(|p| (p.priority_rank, p.id.0));
            if let Some(primary) = enabled.first().copied() {
                let primary_id = primary.id;
                let load_bps = self.links.get(&primary_id).map(|l| l.rx_bps + l.tx_bps).unwrap_or(0) as f64;
                let ref_cap = if primary.shaping.rx.ceil_bps > 0 {
                    primary.shaping.rx.ceil_bps as f64
                } else {
                    10.0 * MB
                };
                let raw_pct = (load_bps / ref_cap) * 100.0;
                step_spillover_ewma(
                    raw_pct,
                    self.policy.multi_wan.spillover_trigger_pct as f64,
                    self.policy.multi_wan.spillover_release_pct as f64,
                    now,
                    primary_id,
                    &self.procs,
                    &mut self.primary_util_ewma,
                    &mut self.spillover_active,
                    &mut self.spillover_hold_until,
                    &mut self.spilled_pids,
                );
            }
        } else {
            self.spillover_active = false;
            self.spillover_hold_until = None;
            self.spilled_pids.clear();
            self.primary_util_ewma *= 1.0 - SPILLOVER_ALPHA;
        }

        let picks: Vec<Option<NicId>> = self
            .procs
            .iter()
            .enumerate()
            .map(|(i, p)| self.pick_nic(i, p.steer, p.pid))
            .collect();

        for (p, pick) in self.procs.iter_mut().zip(picks) {
            p.nic = pick;
            if !connected || pick.is_none() {
                p.rx = 0.0;
                p.tx = 0.0;
                continue;
            }
            let wave = 0.55 + 0.45 * (t * 0.35 + p.phase).sin();
            let burst = if fastrand::u8(0..40) == 0 { 2.5 } else { 1.0 };
            let mut rx = p.weight * 1.4 * MB * wave * burst * (0.85 + fastrand::f64() * 0.3);
            let mut tx = rx * (0.06 + 0.08 * fastrand::f64());
            if pick == Some(WIFI) && self.phase == FailoverPhase::Degraded {
                rx *= 0.3;
                tx *= 0.3;
            }
            if p.rx_cap_kbps > 0 {
                rx = rx.min(p.rx_cap_kbps as f64 * 1024.0);
            }
            if p.tx_cap_kbps > 0 {
                tx = tx.min(p.tx_cap_kbps as f64 * 1024.0);
            }
            p.rx = rx;
            p.tx = tx;
        }

        // Per-NIC HTB ceiling across all policy NICs.
        let mut shaped = false;
        for pol in &self.policy.nics {
            let cap_rx = pol.shaping.rx.ceil_bps as f64;
            let cap_tx = pol.shaping.tx.ceil_bps as f64;
            let sum_rx: f64 = self.procs.iter().filter(|p| p.nic == Some(pol.id)).map(|p| p.rx).sum();
            let sum_tx: f64 = self.procs.iter().filter(|p| p.nic == Some(pol.id)).map(|p| p.tx).sum();
            let fr = if cap_rx > 0.0 && sum_rx > cap_rx { cap_rx / sum_rx } else { 1.0 };
            let ft = if cap_tx > 0.0 && sum_tx > cap_tx { cap_tx / sum_tx } else { 1.0 };
            if fr < 1.0 || ft < 1.0 {
                shaped = true;
            }
            for p in self.procs.iter_mut().filter(|p| p.nic == Some(pol.id)) {
                p.rx *= fr;
                p.tx *= ft;
            }
        }
        if shaped && self.last_shape_log.elapsed() > Duration::from_secs(4) {
            self.last_shape_log = Instant::now();
            self.log(LogLevel::Info, LogCategory::Shape, 0, "net-daemon", "htb", "HTB ceiling reached; queueing excess", None);
        }

        // Aggregate per NIC and accumulate counters.
        let mut metered_map: HashMap<NicId, bool> = HashMap::new();
        for pol in &self.policy.nics {
            metered_map.insert(pol.id, pol.is_metered);
            let rx: f64 = self.procs.iter().filter(|p| p.nic == Some(pol.id)).map(|p| p.rx).sum();
            let tx: f64 = self.procs.iter().filter(|p| p.nic == Some(pol.id)).map(|p| p.tx).sum();
            let link = self.links.entry(pol.id).or_insert_with(|| LinkSim::new(2.0, 20.0, true));
            link.rx_bps = rx as u64;
            link.tx_bps = tx as u64;
            link.rx_total += (rx * dt) as u64;
            link.tx_total += (tx * dt) as u64;
        }
        for p in &mut self.procs {
            let b = ((p.rx + p.tx) * dt) as u64;
            if let Some(id) = p.nic {
                if metered_map.get(&id).copied().unwrap_or(false) {
                    p.metered_bytes += b;
                } else {
                    p.unmetered_bytes += b;
                }
            }
        }
    }

    fn compute_steering_role(
        &self,
        pol: &NicPolicy,
        top_primary_id: Option<NicId>,
        total_active_weight: u32,
        total_bps: u64,
        now: Instant,
    ) -> NicSteeringRole {
        let Some(link) = self.links.get(&pol.id) else {
            return NicSteeringRole::Offline;
        };
        if !pol.enabled || !link.is_up {
            return NicSteeringRole::Offline;
        }
        if !self.is_healthy(pol.id) {
            return NicSteeringRole::Degraded;
        }
        if pol.id == WIFI {
            if let FailoverPhase::Recovering { until } = self.phase {
                let remaining = until.saturating_duration_since(now).as_secs().max(1).min(u16::MAX as u64) as u16;
                return NicSteeringRole::Recovering { remaining_secs: remaining };
            }
        }
        if self.state != ConnState::Connected {
            return NicSteeringRole::Standby;
        }
        let link_bps = link.rx_bps + link.tx_bps;
        let carrying_traffic = link_bps > 0;
        if self.policy.routing_mode == EngineRoutingMode::WeightedLoadBalance {
            let share = (pol.lb_weight.max(1) as u32 * 100)
                .checked_div(total_active_weight)
                .map(|s| s.clamp(1, 100) as u8)
                .unwrap_or(0);
            return if carrying_traffic {
                NicSteeringRole::LoadBalanceActive { share_pct: share }
            } else {
                NicSteeringRole::Standby
            };
        }
        if self.policy.routing_mode == EngineRoutingMode::BandwidthSpillover && self.spillover_active && carrying_traffic && Some(pol.id) != top_primary_id {
            let share = (link_bps * 100)
                .checked_div(total_bps)
                .map(|s| s.clamp(1, 99) as u8)
                .unwrap_or(25);
            return NicSteeringRole::LoadBalanceActive { share_pct: share };
        }
        if carrying_traffic {
            if Some(pol.id) == top_primary_id && (self.phase == FailoverPhase::Normal || self.policy.routing_mode != EngineRoutingMode::FailoverRecover) {
                NicSteeringRole::ActivePrimary
            } else {
                NicSteeringRole::FailoverActive
            }
        } else {
            NicSteeringRole::Standby
        }
    }

    fn emit_tick(&mut self) {
        let now = Instant::now();
        let mut sorted_nics: Vec<NicPolicy> = self.policy.nics.clone();
        sorted_nics.sort_by_key(|p| (p.priority_rank, p.id.0));

        let top_primary_id = sorted_nics.iter().find(|p| p.enabled && self.links.get(&p.id).is_some_and(|l| l.is_up)).map(|p| p.id);
        let total_active_weight: u32 = sorted_nics
            .iter()
            .filter(|p| self.is_healthy(p.id))
            .map(|p| p.lb_weight.max(1) as u32)
            .sum();
        let total_bps: u64 = sorted_nics
            .iter()
            .filter_map(|p| self.links.get(&p.id).map(|l| l.rx_bps + l.tx_bps))
            .sum();

        let nics = sorted_nics
            .iter()
            .map(|pol| {
                let l = self.links.get(&pol.id);
                let active = pol.enabled && l.is_some_and(|x| x.is_up);
                let steering_role = self.compute_steering_role(pol, top_primary_id, total_active_weight, total_bps, now);
                let wan = if active { l.map(|x| x.wan_rtt) } else { None };
                let gw = if active { l.map(|x| x.gw_rtt) } else { None };
                NicSample {
                    nic: pol.id,
                    class: if pol.is_metered { LinkClass::Metered } else { LinkClass::Unmetered },
                    rx_bps: if active { l.map(|x| x.rx_bps).unwrap_or(0) } else { 0 },
                    tx_bps: if active { l.map(|x| x.tx_bps).unwrap_or(0) } else { 0 },
                    rx_total: l.map(|x| x.rx_total).unwrap_or(0),
                    tx_total: l.map(|x| x.tx_total).unwrap_or(0),
                    latency_ms: wan,
                    gateway_rtt_ms: gw,
                    wan_rtt_ms: wan,
                    loss_pct: if active { l.map(|x| x.loss).unwrap_or(0.0) } else { 100.0 },
                    up: active,
                    steering_role,
                }
            })
            .collect();

        let markers = std::mem::take(&mut self.pending_markers);
        self.n.send(Inbound::Event(Event::Telemetry(TelemetryTick {
            unix_ms: now_ms(),
            state: self.state,
            nics,
            markers,
        })));
    }

    fn emit_processes(&self) {
        let rows = self
            .procs
            .iter()
            .map(|p| ProcessRow {
                pid: p.pid,
                name: p.name.to_owned(),
                tx_bps: p.tx as u64,
                rx_bps: p.rx as u64,
                connections: 1 + (p.weight * 6.0) as u32,
                steer: p.steer,
                upstream: p.upstream,
                active_nic: p.nic,
                rx_cap_kbps: p.rx_cap_kbps,
                tx_cap_kbps: p.tx_cap_kbps,
                unmetered_bytes: p.unmetered_bytes,
                metered_bytes: p.metered_bytes,
            })
            .collect();
        self.n.send(Inbound::Event(Event::Processes(rows)));
    }

    /// Random structured routing log lines.
    fn chatter(&self) {
        if self.state != ConnState::Connected {
            return;
        }
        if fastrand::f32() < 0.45 {
            let active: Vec<&MockProc> = self.procs.iter().filter(|p| p.rx > 0.0).collect();
            if let Some(p) = active.get(fastrand::usize(0..active.len().max(1))) {
                let remote = format!(
                    "{}.{}.{}.{}:{}",
                    fastrand::u8(20..220),
                    fastrand::u8(..),
                    fastrand::u8(..),
                    fastrand::u8(1..255),
                    [443, 443, 443, 80, 53, 8443][fastrand::usize(0..6)]
                );
                let nic_name = p.nic.map(|id| self.nic_name(id)).unwrap_or_else(|| "None".into());
                let via_proxy = match (p.upstream, &self.policy.upstream) {
                    (ProcUpstream::Direct, _) | (_, UpstreamConfig::None) => false,
                    (ProcUpstream::Proxy, _) | (ProcUpstream::Inherit, _) => true,
                };
                if via_proxy && fastrand::bool() {
                    self.log(
                        LogLevel::Info,
                        LogCategory::Upstream,
                        p.pid,
                        p.name,
                        &remote,
                        &format!("CONNECT via upstream, egress {nic_name}"),
                        p.nic,
                    );
                } else {
                    self.log(
                        LogLevel::Info,
                        LogCategory::Steer,
                        p.pid,
                        p.name,
                        &remote,
                        &format!("flow -> {nic_name} ({:?})", p.steer),
                        p.nic,
                    );
                }
            }
        }
        if fastrand::u8(0..120) == 0 {
            self.log(
                LogLevel::Warn,
                LogCategory::Error,
                1840,
                "svchost.exe",
                "8.8.8.8:53",
                "DNS query timeout (retrying on alternate NIC)",
                Some(WIFI),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_spillover_ewma(
    raw_pct: f64,
    trigger_pct: f64,
    release_pct: f64,
    now: Instant,
    primary_id: NicId,
    procs: &[MockProc],
    ewma: &mut f64,
    spillover_active: &mut bool,
    hold_until: &mut Option<Instant>,
    spilled_pids: &mut HashSet<u32>,
) {
    *ewma = SPILLOVER_ALPHA * raw_pct + (1.0 - SPILLOVER_ALPHA) * *ewma;
    let active_on_primary = procs.iter().filter(|p| p.nic == Some(primary_id)).count();

    if !*spillover_active && *ewma >= trigger_pct {
        *spillover_active = true;
        *hold_until = Some(now + SPILLOVER_MIN_HOLD);
    }

    if *spillover_active {
        // Admit one excess unspilled Auto/AutoEco flow per tick when EWMA exceeds trigger,
        // keeping existing primary flows sticky and preserving >= 50% of active flows on primary.
        if *ewma >= trigger_pct && active_on_primary > 4 {
            if let Some(candidate) = procs
                .iter()
                .filter(|p| {
                    p.nic == Some(primary_id)
                        && matches!(p.steer, Steer::Auto | Steer::AutoEco)
                        && !spilled_pids.contains(&p.pid)
                })
                .max_by(|a, b| (a.rx + a.tx).total_cmp(&(b.rx + b.tx)).then_with(|| a.weight.total_cmp(&b.weight)))
            {
                spilled_pids.insert(candidate.pid);
            }
        } else if !hold_until.is_some_and(|t| now < t) && *ewma <= release_pct {
            // Gradually release one spilled flow back once hold window elapsed and EWMA is safely below release threshold.
            if let Some(&pid_to_release) = spilled_pids.iter().min() {
                spilled_pids.remove(&pid_to_release);
                *hold_until = Some(now + Duration::from_millis(750));
            }
            if spilled_pids.is_empty() {
                *spillover_active = false;
                *hold_until = None;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn select_nic(
    policy: &PolicySet,
    links: &HashMap<NicId, LinkSim>,
    phase: FailoverPhase,
    proc_idx: usize,
    steer: Steer,
    pid: u32,
    tick_no: u64,
    sticky_nic: Option<NicId>,
    spillover_active: bool,
    spilled_pids: &HashSet<u32>,
) -> Option<NicId> {
    let mut enabled: Vec<&NicPolicy> = policy
        .nics
        .iter()
        .filter(|p| p.enabled && links.get(&p.id).is_some_and(|l| l.is_up))
        .collect();
    enabled.sort_by_key(|p| (p.priority_rank, p.id.0));

    match steer {
        Steer::Block => return None,
        Steer::Pin(id) => {
            return enabled.iter().find(|p| p.id == id).map(|p| p.id);
        }
        Steer::AutoEco => {
            enabled.retain(|p| !p.is_metered);
        }
        Steer::Auto | Steer::Bypass => {}
    }

    if enabled.is_empty() {
        return None;
    }

    let mut healthy: Vec<&NicPolicy> = enabled
        .iter()
        .copied()
        .filter(|p| {
            if p.id == WIFI && matches!(phase, FailoverPhase::Degraded | FailoverPhase::Recovering { .. }) {
                return false;
            }
            links.get(&p.id).is_some_and(|l| {
                l.is_up
                    && l.wan_rtt <= policy.multi_wan.failover_max_rtt_ms as f32
                    && l.loss <= policy.multi_wan.failover_max_loss_pct as f32
            })
        })
        .collect();
    if healthy.is_empty() {
        healthy = enabled;
    }

    match policy.routing_mode {
        EngineRoutingMode::FailoverRecover => {
            if !policy.multi_wan.preemptive_switchback && steer != Steer::AutoEco {
                if let Some(sticky) = sticky_nic {
                    if healthy.iter().any(|p| p.id == sticky) {
                        return Some(sticky);
                    }
                }
            }
            Some(healthy[0].id)
        }
        EngineRoutingMode::WeightedLoadBalance => {
            let total_w: usize = healthy.iter().map(|p| p.lb_weight.max(1) as usize).sum();
            if total_w == 0 {
                return Some(healthy[0].id);
            }
            match policy.lb_strategy {
                LoadBalanceStrategy::StickyIpHash => {
                    let h = ((pid as usize).wrapping_mul(2654435761) ^ proc_idx.wrapping_mul(97)) % total_w;
                    Some(pick_weighted_bucket(&healthy, h))
                }
                LoadBalanceStrategy::WeightedRoundRobin => {
                    let slot = ((tick_no as usize / 2) + proc_idx * 13) % total_w;
                    Some(pick_weighted_bucket(&healthy, slot))
                }
                LoadBalanceStrategy::LeastUtilized => healthy
                    .iter()
                    .enumerate()
                    .min_by(|(ia, a), (ib, b)| {
                        let la = links.get(&a.id).map(|l| l.rx_bps + l.tx_bps).unwrap_or(0) as f64 / a.lb_weight.max(1) as f64
                            + ((*ia + proc_idx) % healthy.len()) as f64 * 100.0;
                        let lb = links.get(&b.id).map(|l| l.rx_bps + l.tx_bps).unwrap_or(0) as f64 / b.lb_weight.max(1) as f64
                            + ((*ib + proc_idx) % healthy.len()) as f64 * 100.0;
                        la.total_cmp(&lb)
                    })
                    .map(|(_, p)| p.id),
            }
        }
        EngineRoutingMode::CostLatencySmart => {
            let unmetered: Vec<&NicPolicy> = healthy.iter().copied().filter(|p| !p.is_metered).collect();
            let pool = if unmetered.is_empty() { &healthy } else { &unmetered };
            pool.iter()
                .min_by(|a, b| {
                    let ra = links.get(&a.id).map(|l| l.wan_rtt).unwrap_or(999.0);
                    let rb = links.get(&b.id).map(|l| l.wan_rtt).unwrap_or(999.0);
                    ra.total_cmp(&rb)
                })
                .map(|p| p.id)
        }
        EngineRoutingMode::BandwidthSpillover => {
            if spillover_active && spilled_pids.contains(&pid) && healthy.len() > 1 {
                Some(healthy[1 + (pid as usize % (healthy.len() - 1))].id)
            } else {
                Some(healthy[0].id)
            }
        }
    }
}

fn pick_weighted_bucket(healthy: &[&NicPolicy], slot: usize) -> NicId {
    let mut acc = 0usize;
    for p in healthy {
        acc += p.lb_weight.max(1) as usize;
        if slot < acc {
            return p.id;
        }
    }
    healthy[0].id
}

fn make_probe(nic: NicId, kind: ProbeKind, rtt: f32, degraded: bool) -> ProbeResult {
    let samples = if kind == ProbeKind::Latency { 20 } else { 40 };
    let jitter = if degraded { 30.0 + fastrand::f32() * 40.0 } else { 1.0 + fastrand::f32() * 3.0 };
    let min = (rtt * 0.8).max(1.0);
    let avg = rtt;
    let p95 = avg + jitter * 1.8;
    let bloat = (kind == ProbeKind::Bufferbloat).then(|| {
        if nic == USB {
            20.0 + fastrand::f32() * 90.0
        } else if degraded {
            120.0 + fastrand::f32() * 200.0
        } else {
            2.0 + fastrand::f32() * 20.0
        }
    });
    ProbeResult {
        nic,
        kind,
        samples,
        min_ms: min,
        avg_ms: avg,
        p95_ms: p95,
        max_ms: p95 + jitter,
        jitter_ms: jitter,
        loss_pct: if degraded { 8.0 } else { 0.0 },
        bloat_ms: bloat,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_has_bloat_only_for_bufferbloat() {
        assert!(make_probe(WIFI, ProbeKind::Latency, 15.0, false).bloat_ms.is_none());
        let p = make_probe(USB, ProbeKind::Bufferbloat, 50.0, false);
        assert!(p.bloat_ms.is_some());
        assert!(p.bloat_grade().is_some());
        assert!(p.min_ms <= p.avg_ms && p.avg_ms <= p.p95_ms && p.p95_ms <= p.max_ms);
    }

    #[test]
    fn default_policy_priority_order() {
        let p = default_policy();
        assert_eq!(p.nics.len(), 3);
        assert_eq!((p.nics[0].id, p.nics[0].custom_alias.as_str(), p.nics[0].priority_rank, p.nics[0].is_metered), (WIFI, "Wi-Fi Home", 1, false));
        assert_eq!((p.nics[1].id, p.nics[1].custom_alias.as_str(), p.nics[1].priority_rank, p.nics[1].is_metered), (ETH, "Ethernet", 2, false));
        assert_eq!((p.nics[2].id, p.nics[2].custom_alias.as_str(), p.nics[2].priority_rank, p.nics[2].is_metered), (USB, "USB Tethering", 3, true));
        assert_eq!(procs().len(), 26);
    }

    #[test]
    fn host_catalog_has_six_adapters() {
        let cat = host_adapters_catalog();
        assert_eq!(cat.len(), 6);
        assert!(cat.iter().any(|a| a.windows_friendly_name == "Realtek PCIe 2.5GbE Ethernet" && a.is_up));
        assert!(cat.iter().any(|a| a.windows_friendly_name == "USB-C LAN Dock" && !a.is_up));
        assert!(cat.iter().any(|a| a.windows_friendly_name == "Bluetooth PAN" && !a.is_up));
    }

    #[test]
    fn auto_eco_skips_metered_on_failover() {
        let mut links = HashMap::new();
        let mut wifi = LinkSim::new(2.0, 16.0, true);
        wifi.wan_rtt = 300.0;
        wifi.loss = 8.0;
        links.insert(WIFI, wifi);
        links.insert(ETH, LinkSim::new(1.0, 12.0, true));
        links.insert(USB, LinkSim::new(6.0, 48.0, true));

        let mut policy = default_policy();
        let empty = HashSet::new();
        // With P2 Ethernet enabled, both Auto and AutoEco use P2 Ethernet instead of metered P3 USB.
        assert_eq!(select_nic(&policy, &links, FailoverPhase::Degraded, 0, Steer::Auto, 1200, 1, Some(ETH), false, &empty), Some(ETH));
        assert_eq!(select_nic(&policy, &links, FailoverPhase::Degraded, 0, Steer::AutoEco, 1200, 1, Some(ETH), false, &empty), Some(ETH));

        // When P2 Ethernet is disabled and Wi-Fi is degraded (up), Auto uses P3 USB while AutoEco never uses metered USB.
        policy.nics[1].enabled = false;
        assert_eq!(select_nic(&policy, &links, FailoverPhase::Degraded, 0, Steer::Auto, 1200, 1, Some(USB), false, &empty), Some(USB));
        assert_eq!(select_nic(&policy, &links, FailoverPhase::Degraded, 0, Steer::AutoEco, 1200, 1, Some(USB), false, &empty), Some(WIFI));

        // When Wi-Fi is completely down as well, AutoEco returns None rather than falling back to metered USB.
        links.get_mut(&WIFI).unwrap().is_up = false;
        assert_eq!(select_nic(&policy, &links, FailoverPhase::Degraded, 0, Steer::Auto, 1200, 1, Some(USB), false, &empty), Some(USB));
        assert_eq!(select_nic(&policy, &links, FailoverPhase::Degraded, 0, Steer::AutoEco, 1200, 1, Some(USB), false, &empty), None);
    }

    #[test]
    fn spillover_ewma_damping_prevents_oscillation() {
        let mut proc_list = procs();
        for p in &mut proc_list {
            p.nic = Some(WIFI);
            p.rx = p.weight * MB;
        }
        let mut ewma = 0.0;
        let mut active = false;
        let mut hold = None;
        let mut spilled = HashSet::new();
        let t0 = Instant::now();

        // Simulate 40 ticks (10 seconds); once EWMA crosses 75%, gate stays open during 2s hold
        // even on a single-tick dip, and spilled flows do not flip-flop every tick.
        let mut transitions = 0u32;
        let mut prev_active = false;
        for step in 0..40u64 {
            let now = t0 + Duration::from_millis(step * 250);
            let primary_load_pct = if step == 12 {
                // Single-tick transient dip should be absorbed by EWMA + minimum hold window.
                45.0
            } else {
                let on_primary: f64 = proc_list
                    .iter()
                    .filter(|p| !spilled.contains(&p.pid))
                    .map(|p| p.rx)
                    .sum();
                (on_primary / (10.0 * MB)) * 100.0
            };
            step_spillover_ewma(primary_load_pct, 75.0, 60.0, now, WIFI, &proc_list, &mut ewma, &mut active, &mut hold, &mut spilled);
            if active != prev_active {
                transitions += 1;
                prev_active = active;
            }
        }
        assert!(active);
        assert!(!spilled.is_empty());
        assert_eq!(transitions, 1);
    }
}
