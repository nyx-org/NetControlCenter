//! Transient UI state (selection, drafts, filters, sort-freeze bookkeeping).

use shared_proto::inspector::ProbeKind;
use shared_proto::policy::{EngineRoutingMode, LinkClass, LoadBalanceStrategy, MultiWanConfig, NicId, NicPolicy, NicRole, PolicySet, UpstreamConfig};
use shared_proto::telemetry::{ConnState, LogCategory};
use std::collections::HashMap;
use std::time::Instant;

use crate::model::WIFI;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Processes,
    RoutingEngine,
    Logs,
    Upstream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcFilter {
    #[default]
    All,
    Active,
    Pinned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SparklineStyle {
    RawStep,
    #[default]
    EmaDamped,
    SmoothSpline,
}

impl SparklineStyle {
    pub const ALL: [Self; 3] = [Self::RawStep, Self::EmaDamped, Self::SmoothSpline];

    pub fn label(self) -> &'static str {
        match self {
            Self::RawStep => "Raw Step (1:1 Exact)",
            Self::EmaDamped => "EMA Damped (Balanced)",
            Self::SmoothSpline => "Smooth Spline (Catmull-Rom)",
        }
    }

    pub fn short_tag(self) -> &'static str {
        match self {
            Self::RawStep => "STEP",
            Self::EmaDamped => "EMA",
            Self::SmoothSpline => "SPLINE",
        }
    }
}

/// Editable copy of one NIC's policy; only sent on APPLY.
#[derive(Debug, Clone)]
pub struct NicDraft {
    pub nic: NicId,
    pub from_rev: u64,
    pub dirty: bool,
    pub custom_alias: String,
    pub probe_wan_target: String,
    pub kill_switch_strict: bool,
    pub priority_rank: u8,
    pub lb_weight: u8,
    pub is_metered: bool,
    pub enabled: bool,
    pub role: NicRole,
    pub spillover_kbps: u32,
    pub rx_kbps: u32,
    pub tx_kbps: u32,
}

impl NicDraft {
    pub fn from_policy(p: &NicPolicy, rev: u64) -> Self {
        let kb = |bytes: u64| (bytes / 1024).min(u32::MAX as u64) as u32;
        Self {
            nic: p.id,
            from_rev: rev,
            dirty: false,
            custom_alias: p.custom_alias.clone(),
            probe_wan_target: if p.probe_wan_target.trim().is_empty() {
                "1.1.1.1".to_owned()
            } else {
                p.probe_wan_target.clone()
            },
            kill_switch_strict: p.kill_switch_strict,
            priority_rank: p.priority_rank.max(1),
            lb_weight: p.lb_weight.clamp(1, 100),
            is_metered: p.is_metered,
            enabled: p.enabled,
            role: p.role,
            spillover_kbps: p.spillover_kbps,
            rx_kbps: kb(p.shaping.rx.ceil_bps),
            tx_kbps: kb(p.shaping.tx.ceil_bps),
        }
    }

    pub fn apply_to(&self, p: &mut NicPolicy) {
        p.custom_alias = self.custom_alias.trim().to_owned();
        p.probe_wan_target = if self.probe_wan_target.trim().is_empty() {
            "1.1.1.1".to_owned()
        } else {
            self.probe_wan_target.trim().to_owned()
        };
        p.kill_switch_strict = self.kill_switch_strict;
        p.priority_rank = self.priority_rank.max(1);
        p.lb_weight = self.lb_weight.clamp(1, 100);
        p.is_metered = self.is_metered;
        p.class = if self.is_metered { LinkClass::Metered } else { LinkClass::Unmetered };
        p.enabled = self.enabled;
        p.role = self.role;
        p.spillover_kbps = self.spillover_kbps;
        for (class, kbps) in [(&mut p.shaping.rx, self.rx_kbps), (&mut p.shaping.tx, self.tx_kbps)] {
            let bytes = kbps as u64 * 1024;
            class.rate_bps = bytes;
            class.ceil_bps = bytes;
            if bytes > 0 && class.burst_bytes == 0 {
                class.burst_bytes = (bytes / 10).clamp(16 * 1024, u32::MAX as u64) as u32;
            }
        }
    }
}

/// Editable draft of the multi-WAN failover & load-balancing engine configuration.
#[derive(Debug, Clone, Default)]
pub struct RoutingEngineDraft {
    pub from_rev: Option<u64>,
    pub dirty: bool,
    pub nics: Vec<NicPolicy>,
    pub routing_mode: EngineRoutingMode,
    pub lb_strategy: LoadBalanceStrategy,
    pub multi_wan: MultiWanConfig,
    pub note: Option<(bool, String)>,
}

impl RoutingEngineDraft {
    pub fn from_policy(pol: &PolicySet) -> Self {
        let mut nics = pol.nics.clone();
        nics.sort_by_key(|n| (n.priority_rank, n.id.0));
        Self {
            from_rev: Some(pol.revision),
            dirty: false,
            nics,
            routing_mode: pol.routing_mode,
            lb_strategy: pol.lb_strategy,
            multi_wan: pol.multi_wan.clone(),
            note: None,
        }
    }

    pub fn apply_to(&self, pol: &mut PolicySet) {
        pol.nics.retain(|n| self.nics.iter().any(|e| e.id == n.id));
        for edited in &self.nics {
            if let Some(target) = pol.nics.iter_mut().find(|n| n.id == edited.id) {
                target.custom_alias = edited.custom_alias.trim().to_owned();
                target.probe_wan_target = edited.probe_wan_target.clone();
                target.kill_switch_strict = edited.kill_switch_strict;
                target.priority_rank = edited.priority_rank.max(1);
                target.lb_weight = edited.lb_weight.clamp(1, 100);
                target.is_metered = edited.is_metered;
                target.class = if edited.is_metered { LinkClass::Metered } else { LinkClass::Unmetered };
                target.enabled = edited.enabled;
                target.role = edited.role;
            } else {
                let mut inserted = edited.clone();
                inserted.custom_alias = inserted.custom_alias.trim().to_owned();
                inserted.priority_rank = inserted.priority_rank.max(1);
                inserted.lb_weight = inserted.lb_weight.clamp(1, 100);
                inserted.class = if inserted.is_metered { LinkClass::Metered } else { LinkClass::Unmetered };
                pol.nics.push(inserted);
            }
        }
        pol.routing_mode = self.routing_mode;
        pol.lb_strategy = self.lb_strategy;
        let mut mw = self.multi_wan.clone();
        mw.probe_interval_ms = mw.probe_interval_ms.max(100);
        mw.failover_consecutive_fails = mw.failover_consecutive_fails.max(1);
        mw.spillover_release_pct = mw.spillover_release_pct.min(mw.spillover_trigger_pct);
        pol.multi_wan = mw;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpMode {
    Direct,
    Socks5,
    WireGuard,
}

#[derive(Debug, Clone)]
pub struct UpstreamDraft {
    pub mode: UpMode,
    pub kill_switch_strict: bool,
    pub s_host: String,
    pub s_port: String,
    pub s_auth: bool,
    pub s_user: String,
    pub s_pass: String,
    pub s_udp: bool,
    pub wg_endpoint: String,
    pub wg_private: String,
    pub wg_peer_pub: String,
    pub wg_psk: String,
    pub wg_address: String,
    pub wg_mtu: u16,
    pub wg_allowed: String,
    pub wg_keepalive: u16,
    pub from_rev: Option<u64>,
    pub dirty: bool,
    pub paste: String,
    pub note: Option<(bool, String)>,
}

impl Default for UpstreamDraft {
    fn default() -> Self {
        Self {
            mode: UpMode::Direct,
            kill_switch_strict: false,
            s_host: String::new(),
            s_port: "1080".into(),
            s_auth: false,
            s_user: String::new(),
            s_pass: String::new(),
            s_udp: true,
            wg_endpoint: String::new(),
            wg_private: String::new(),
            wg_peer_pub: String::new(),
            wg_psk: String::new(),
            wg_address: String::new(),
            wg_mtu: 1420,
            wg_allowed: "0.0.0.0/0, ::/0".into(),
            wg_keepalive: 25,
            from_rev: None,
            dirty: false,
            paste: String::new(),
            note: None,
        }
    }
}

impl UpstreamDraft {
    pub fn from_config(c: &UpstreamConfig, kill_switch_strict: bool, rev: u64) -> Self {
        let mut d = Self { from_rev: Some(rev), kill_switch_strict, ..Self::default() };
        match c {
            UpstreamConfig::None => {}
            UpstreamConfig::Socks5 { host, port, udp_associate, username, password } => {
                d.mode = UpMode::Socks5;
                d.s_host = host.clone();
                d.s_port = port.to_string();
                d.s_udp = *udp_associate;
                d.s_auth = username.is_some();
                d.s_user = username.clone().unwrap_or_default();
                d.s_pass = password.clone().unwrap_or_default();
            }
            UpstreamConfig::WireGuard { endpoint, private_key, peer_public_key, preshared_key, address, mtu, allowed_ips, keepalive_secs } => {
                d.mode = UpMode::WireGuard;
                d.wg_endpoint = endpoint.clone();
                d.wg_private = private_key.clone();
                d.wg_peer_pub = peer_public_key.clone();
                d.wg_psk = preshared_key.clone().unwrap_or_default();
                d.wg_address = address.clone();
                d.wg_mtu = *mtu;
                d.wg_allowed = allowed_ips.join(", ");
                d.wg_keepalive = *keepalive_secs;
            }
        }
        d
    }

    pub fn to_config(&self) -> Result<UpstreamConfig, String> {
        match self.mode {
            UpMode::Direct => Ok(UpstreamConfig::None),
            UpMode::Socks5 => {
                let host = self.s_host.trim();
                if host.is_empty() {
                    return Err("SOCKS5 host is required".into());
                }
                let port: u16 = self.s_port.trim().parse().map_err(|_| "SOCKS5 port must be 1-65535".to_owned())?;
                if port == 0 {
                    return Err("SOCKS5 port must be 1-65535".into());
                }
                if self.s_auth && self.s_user.is_empty() {
                    return Err("username required when auth is enabled".into());
                }
                Ok(UpstreamConfig::Socks5 {
                    host: host.to_owned(),
                    port,
                    udp_associate: self.s_udp,
                    username: self.s_auth.then(|| self.s_user.clone()),
                    password: self.s_auth.then(|| self.s_pass.clone()),
                })
            }
            UpMode::WireGuard => {
                let req = |v: &str, what: &str| {
                    if v.trim().is_empty() {
                        Err(format!("WireGuard {what} is required"))
                    } else {
                        Ok(v.trim().to_owned())
                    }
                };
                let endpoint = req(&self.wg_endpoint, "endpoint")?;
                if !endpoint.contains(':') {
                    return Err("WireGuard endpoint must be host:port".into());
                }
                let allowed: Vec<String> = self.wg_allowed.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
                if allowed.is_empty() {
                    return Err("AllowedIPs must not be empty".into());
                }
                if !(576..=1500).contains(&self.wg_mtu) {
                    return Err("MTU must be 576-1500".into());
                }
                Ok(UpstreamConfig::WireGuard {
                    endpoint,
                    private_key: req(&self.wg_private, "private key")?,
                    peer_public_key: req(&self.wg_peer_pub, "peer public key")?,
                    preshared_key: (!self.wg_psk.trim().is_empty()).then(|| self.wg_psk.trim().to_owned()),
                    address: req(&self.wg_address, "tunnel address")?,
                    mtu: self.wg_mtu,
                    allowed_ips: allowed,
                    keepalive_secs: self.wg_keepalive,
                })
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AddSourceModal {
    pub open: bool,
    pub alias_inputs: HashMap<String, String>,
    pub metered_flags: HashMap<String, bool>,
}

pub struct UiState {
    pub selected: NicId,
    pub tab: Tab,
    pub draft: Option<NicDraft>,
    pub routing: RoutingEngineDraft,
    pub upstream: UpstreamDraft,
    pub add_source: AddSourceModal,
    pub menu_bar_open: bool,
    pub alt_down: bool,
    pub alt_used_with_other_key: bool,
    pub help_modal_open: bool,
    pub show_inspector: bool,
    pub show_cards: bool,
    pub show_sparkline: bool,
    pub show_ticker: bool,
    pub show_tabs: bool,
    pub sparkline_style: SparklineStyle,
    pub telemetry_interval_ms: u32,
    pub ui_scale: f32,
    pub toggle_lock_until: Option<Instant>,
    pub last_conn_state: ConnState,
    pub log_filter: Option<LogCategory>,
    pub log_search: String,
    pub log_follow: bool,
    pub proc_search: String,
    pub proc_filter: ProcFilter,
    pub frozen_order: Vec<u32>,
    pub sort_frozen: bool,
    pub caps_pending: HashMap<u32, (u32, u32)>,
    pub probe_pending: HashMap<(NicId, ProbeKind), Instant>,
    pub status_msg: Option<(String, Instant)>,
    pub confirm_flush: Option<Instant>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            selected: WIFI,
            tab: Tab::Processes,
            draft: None,
            routing: RoutingEngineDraft::default(),
            upstream: UpstreamDraft::default(),
            add_source: AddSourceModal::default(),
            menu_bar_open: false,
            alt_down: false,
            alt_used_with_other_key: false,
            help_modal_open: false,
            show_inspector: true,
            show_cards: true,
            show_sparkline: true,
            show_ticker: true,
            show_tabs: true,
            sparkline_style: SparklineStyle::default(),
            telemetry_interval_ms: 250,
            ui_scale: 1.0,
            toggle_lock_until: None,
            last_conn_state: ConnState::Disconnected,
            log_filter: None,
            log_search: String::new(),
            log_follow: true,
            proc_search: String::new(),
            proc_filter: ProcFilter::All,
            frozen_order: Vec::new(),
            sort_frozen: false,
            caps_pending: HashMap::new(),
            probe_pending: HashMap::new(),
            status_msg: None,
            confirm_flush: None,
        }
    }
}

impl UiState {
    pub fn flash(&mut self, msg: impl Into<String>) {
        self.status_msg = Some((msg.into(), Instant::now()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_proto::policy::NicShaping;

    fn nic() -> NicPolicy {
        NicPolicy {
            id: NicId(2),
            name: "Remote NDIS".into(),
            custom_alias: "USB Tethering".into(),
            adapter_guid: "{GUID-USB}".into(),
            probe_wan_target: "1.1.1.1".into(),
            kill_switch_strict: false,
            priority_rank: 3,
            lb_weight: 20,
            is_metered: true,
            enabled: true,
            class: LinkClass::Metered,
            role: NicRole::Backup,
            spillover_kbps: 0,
            shaping: NicShaping::default(),
        }
    }

    #[test]
    fn draft_roundtrip() {
        let mut p = nic();
        let mut d = NicDraft::from_policy(&p, 1);
        d.custom_alias = "5G Hotspot".into();
        d.probe_wan_target = "8.8.8.8".into();
        d.priority_rank = 1;
        d.lb_weight = 75;
        d.is_metered = false;
        d.rx_kbps = 500;
        d.apply_to(&mut p);
        assert_eq!(p.custom_alias, "5G Hotspot");
        assert_eq!(p.probe_wan_target, "8.8.8.8");
        assert_eq!(p.priority_rank, 1);
        assert_eq!(p.lb_weight, 75);
        assert!(!p.is_metered);
        assert_eq!(p.class, LinkClass::Unmetered);
        assert_eq!(p.shaping.rx.ceil_bps, 500 * 1024);
        assert!(p.shaping.rx.burst_bytes >= 16 * 1024);
        assert_eq!(p.shaping.tx.ceil_bps, 0);
        let back = NicDraft::from_policy(&p, 2);
        assert_eq!((back.custom_alias.as_str(), back.probe_wan_target.as_str(), back.priority_rank, back.lb_weight, back.is_metered, back.rx_kbps), ("5G Hotspot", "8.8.8.8", 1, 75, false, 500));
    }

    #[test]
    fn routing_draft_roundtrip() {
        let mut pol = PolicySet {
            revision: 3,
            nics: vec![nic()],
            ..PolicySet::default()
        };
        let mut d = RoutingEngineDraft::from_policy(&pol);
        d.routing_mode = EngineRoutingMode::WeightedLoadBalance;
        d.lb_strategy = LoadBalanceStrategy::LeastUtilized;
        d.nics[0].custom_alias = "Phone Tether".into();
        d.nics[0].lb_weight = 65;
        d.nics[0].is_metered = false;
        d.multi_wan.spillover_trigger_pct = 70;
        d.multi_wan.spillover_release_pct = 85;
        d.apply_to(&mut pol);
        assert_eq!(pol.routing_mode, EngineRoutingMode::WeightedLoadBalance);
        assert_eq!(pol.lb_strategy, LoadBalanceStrategy::LeastUtilized);
        assert_eq!(pol.nics[0].custom_alias, "Phone Tether");
        assert_eq!(pol.nics[0].lb_weight, 65);
        assert_eq!(pol.nics[0].class, LinkClass::Unmetered);
        assert_eq!(pol.multi_wan.spillover_release_pct, 70);
    }

    #[test]
    fn upstream_validation() {
        let mut d = UpstreamDraft { mode: UpMode::Socks5, ..Default::default() };
        assert!(d.to_config().is_err());
        d.s_host = "127.0.0.1".into();
        assert!(matches!(d.to_config(), Ok(UpstreamConfig::Socks5 { port: 1080, .. })));
        d.s_port = "0".into();
        assert!(d.to_config().is_err());
        d.s_port = "1080".into();
        d.s_auth = true;
        assert!(d.to_config().is_err());
        let w = UpstreamDraft { mode: UpMode::WireGuard, ..Default::default() };
        assert!(w.to_config().is_err());
    }

    #[test]
    fn upstream_config_roundtrip() {
        let d = UpstreamDraft {
            mode: UpMode::WireGuard,
            kill_switch_strict: true,
            wg_endpoint: "h:1".into(),
            wg_private: "k".into(),
            wg_peer_pub: "p".into(),
            wg_address: "10.0.0.2/32".into(),
            ..Default::default()
        };
        let c = d.to_config().unwrap();
        let back = UpstreamDraft::from_config(&c, d.kill_switch_strict, 3);
        assert!(back.kill_switch_strict);
        assert_eq!(back.to_config().unwrap(), c);
    }
}
