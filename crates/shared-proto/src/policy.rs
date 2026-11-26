//! Steering, shaping, multi-WAN engine and upstream policy.

use serde::{Deserialize, Serialize};

/// Identifies a physical NIC by its stable Windows NET_LUID value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NicId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkClass {
    /// Unmetered Wi-Fi / Ethernet.
    Unmetered,
    /// Metered (USB tether / cellular).
    Metered,
}

/// Steering decision for a flow or process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Steer {
    /// Load-balance across all healthy NICs.
    Auto,
    /// Route over unmetered links only, strictly skipping `is_metered == true` links during failover.
    AutoEco,
    /// Pin to one NIC.
    Pin(NicId),
    /// Bypass the tunnel/proxy; go direct via the best NIC.
    Bypass,
    /// Drop.
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MatchKind {
    /// Case-insensitive executable file name, e.g. `chrome.exe`.
    ExeName,
    /// Full image path prefix.
    PathPrefix,
    /// Remote CIDR (IPv4 or IPv6 literal with prefix length).
    RemoteCidr,
    /// Remote TCP/UDP port.
    RemotePort,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRule {
    pub id: u32,
    pub kind: MatchKind,
    pub pattern: String,
    pub action: Steer,
    pub enabled: bool,
}

/// Token-bucket class parameters. `0` means unlimited.
/// All rates in this protocol (`rate_bps`, `ceil_bps`, `rx_bps`, `tx_bps`) are **bytes per second**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HtbClass {
    pub rate_bps: u64,
    pub ceil_bps: u64,
    pub burst_bytes: u32,
    pub priority: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NicShaping {
    pub rx: HtbClass,
    pub tx: HtbClass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum EngineRoutingMode {
    #[default]
    FailoverRecover,
    WeightedLoadBalance,
    CostLatencySmart,
    BandwidthSpillover,
}

impl EngineRoutingMode {
    pub const ALL: [Self; 4] = [
        Self::FailoverRecover,
        Self::WeightedLoadBalance,
        Self::CostLatencySmart,
        Self::BandwidthSpillover,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::FailoverRecover => "Failover & Recover",
            Self::WeightedLoadBalance => "Weighted Load Balance",
            Self::CostLatencySmart => "Cost & Latency Smart",
            Self::BandwidthSpillover => "Bandwidth Spillover",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::FailoverRecover => "Strict priority failover with automatic health-checked recovery.",
            Self::WeightedLoadBalance => "Distribute new flows across all healthy enabled NICs by weight.",
            Self::CostLatencySmart => "Prefer lowest-RTT unmetered interface before metered fallback.",
            Self::BandwidthSpillover => "Use primary until load crosses trigger %, then spill excess flows.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LoadBalanceStrategy {
    #[default]
    StickyIpHash,
    WeightedRoundRobin,
    LeastUtilized,
}

impl LoadBalanceStrategy {
    pub const ALL: [Self; 3] = [Self::StickyIpHash, Self::WeightedRoundRobin, Self::LeastUtilized];

    pub fn label(self) -> &'static str {
        match self {
            Self::StickyIpHash => "Sticky IP Hash",
            Self::WeightedRoundRobin => "Weighted Round Robin",
            Self::LeastUtilized => "Least Utilized",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::StickyIpHash => "Pins flows by src/dst hash to keep TLS and gaming sessions stable.",
            Self::WeightedRoundRobin => "Cycles new flows across NICs strictly proportional to LB weights.",
            Self::LeastUtilized => "Steers new flows to the enabled healthy NIC with lowest current load.",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiWanConfig {
    pub probe_interval_ms: u32,
    pub failover_max_rtt_ms: u32,
    pub failover_max_loss_pct: u8,
    pub failover_consecutive_fails: u8,
    pub flush_tcp_rst_on_failover: bool,
    pub auto_recover_enabled: bool,
    pub preemptive_switchback: bool,
    pub recovery_max_rtt_ms: u32,
    pub recovery_cooldown_secs: u32,
    pub spillover_trigger_pct: u8,
    pub spillover_release_pct: u8,
}

impl Default for MultiWanConfig {
    fn default() -> Self {
        Self {
            probe_interval_ms: 500,
            failover_max_rtt_ms: 150,
            failover_max_loss_pct: 5,
            failover_consecutive_fails: 3,
            flush_tcp_rst_on_failover: true,
            auto_recover_enabled: true,
            preemptive_switchback: true,
            recovery_max_rtt_ms: 80,
            recovery_cooldown_secs: 15,
            spillover_trigger_pct: 80,
            spillover_release_pct: 55,
        }
    }
}

/// Per-process upstream selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ProcUpstream {
    /// Follow the global upstream setting.
    #[default]
    Inherit,
    /// Never use the upstream proxy/VPN.
    Direct,
    /// Always use the upstream proxy/VPN.
    Proxy,
}

/// Role of a NIC in steering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NicRole {
    #[default]
    Primary,
    /// Used only when the primary fails.
    Backup,
    /// Used when primary throughput exceeds the spillover threshold.
    Spillover,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpstreamConfig {
    None,
    Socks5 {
        host: String,
        port: u16,
        udp_associate: bool,
        username: Option<String>,
        /// Plaintext only on the wire to the daemon; daemon stores it DPAPI-sealed.
        password: Option<String>,
    },
    WireGuard {
        endpoint: String,
        /// Base64 32-byte keys.
        private_key: String,
        peer_public_key: String,
        preshared_key: Option<String>,
        address: String,
        mtu: u16,
        allowed_ips: Vec<String>,
        keepalive_secs: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAdapterInfo {
    pub if_index: u32,
    pub adapter_guid: String,
    pub windows_friendly_name: String,
    pub hardware_description: String,
    pub mac_address: String,
    pub ipv4_addr: Option<[u8; 4]>,
    pub gateway_ipv4: Option<[u8; 4]>,
    pub link_speed_mbps: u64,
    pub is_up: bool,
    pub kind_label: String,
    #[serde(default)]
    pub is_virtual: bool,
}

impl HostAdapterInfo {
    pub fn ipv4_string(&self) -> String {
        match self.ipv4_addr {
            Some([a, b, c, d]) => format!("{a}.{b}.{c}.{d}"),
            None => "—".to_owned(),
        }
    }

    pub fn gateway_string(&self) -> String {
        match self.gateway_ipv4 {
            Some([a, b, c, d]) => format!("{a}.{b}.{c}.{d}"),
            None => "—".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicPolicy {
    pub id: NicId,
    pub name: String,
    pub custom_alias: String,
    pub adapter_guid: String,
    pub probe_wan_target: String,
    pub kill_switch_strict: bool,
    /// Priority rank (1 = highest).
    pub priority_rank: u8,
    /// Load balance weight (1..=100).
    pub lb_weight: u8,
    pub is_metered: bool,
    pub enabled: bool,
    pub class: LinkClass,
    pub role: NicRole,
    /// Spillover threshold in KB/s on the primary link (0 = off).
    pub spillover_kbps: u32,
    pub shaping: NicShaping,
}

pub type NicConfig = NicPolicy;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySet {
    pub revision: u64,
    pub nics: Vec<NicPolicy>,
    pub rules: Vec<ProcessRule>,
    pub upstream: UpstreamConfig,
    pub dns_leak_protection: bool,
    pub kill_switch_strict: bool,
    pub routing_mode: EngineRoutingMode,
    pub lb_strategy: LoadBalanceStrategy,
    pub multi_wan: MultiWanConfig,
}

impl Default for PolicySet {
    fn default() -> Self {
        Self {
            revision: 0,
            nics: Vec::new(),
            rules: Vec::new(),
            upstream: UpstreamConfig::None,
            dns_leak_protection: true,
            kill_switch_strict: false,
            routing_mode: EngineRoutingMode::default(),
            lb_strategy: LoadBalanceStrategy::default(),
            multi_wan: MultiWanConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_wan_defaults_are_sane() {
        let cfg = MultiWanConfig::default();
        assert!(cfg.probe_interval_ms > 0);
        assert!(cfg.recovery_max_rtt_ms <= cfg.failover_max_rtt_ms);
        assert!(cfg.spillover_release_pct <= cfg.spillover_trigger_pct);
        assert!(cfg.failover_consecutive_fails >= 1);
    }

    #[test]
    fn policy_set_defaults() {
        let pol = PolicySet::default();
        assert_eq!(pol.revision, 0);
        assert_eq!(pol.routing_mode, EngineRoutingMode::FailoverRecover);
        assert_eq!(pol.lb_strategy, LoadBalanceStrategy::StickyIpHash);
        assert!(pol.dns_leak_protection);
        assert_eq!(EngineRoutingMode::ALL.len(), 4);
        assert_eq!(LoadBalanceStrategy::ALL.len(), 3);
    }
}
