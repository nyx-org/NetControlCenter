//! Real-time telemetry pushed from the daemon to the UI.

use crate::policy::{LinkClass, NicId};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnState {
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
}

impl ConnState {
    /// The master toggle is locked while a transition is in flight.
    pub fn is_transitioning(self) -> bool {
        matches!(self, ConnState::Connecting | ConnState::Disconnecting)
    }

    /// State requested by a toggle click; `None` when locked.
    pub fn toggle_target(self) -> Option<ConnState> {
        match self {
            ConnState::Disconnected => Some(ConnState::Connecting),
            ConnState::Connected => Some(ConnState::Disconnecting),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NicSteeringRole {
    ActivePrimary,
    FailoverActive,
    LoadBalanceActive { share_pct: u8 },
    #[default]
    Standby,
    Recovering { remaining_secs: u16 },
    Degraded,
    Offline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparklineMarker {
    pub unix_ms: u64,
    pub recovery: bool,
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NicSample {
    pub nic: NicId,
    pub class: LinkClass,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_total: u64,
    pub tx_total: u64,
    pub latency_ms: Option<f32>,
    pub gateway_rtt_ms: Option<f32>,
    pub wan_rtt_ms: Option<f32>,
    pub loss_pct: f32,
    pub up: bool,
    pub steering_role: NicSteeringRole,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryTick {
    pub unix_ms: u64,
    pub state: ConnState,
    pub nics: Vec<NicSample>,
    pub markers: Vec<SparklineMarker>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    Info,
    Warn,
    Alert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogCategory {
    Steer,
    Failover,
    Shape,
    Upstream,
    Error,
}

impl LogCategory {
    pub fn label(self) -> &'static str {
        match self {
            LogCategory::Steer => "STEER",
            LogCategory::Failover => "FAILOVER",
            LogCategory::Shape => "SHAPE",
            LogCategory::Upstream => "UPSTREAM",
            LogCategory::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteLogEntry {
    pub unix_ms: u64,
    pub level: LogLevel,
    pub category: LogCategory,
    pub pid: u32,
    pub process: String,
    pub remote: String,
    pub decision: String,
    pub nic: Option<NicId>,
}

/// One row of the Process Matrix tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRow {
    pub pid: u32,
    pub name: String,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub connections: u32,
    pub steer: crate::policy::Steer,
    pub upstream: crate::policy::ProcUpstream,
    /// NIC currently carrying most of the process's traffic.
    pub active_nic: Option<NicId>,
    pub rx_cap_kbps: u32,
    pub tx_cap_kbps: u32,
    /// Session byte totals per link class.
    pub unmetered_bytes: u64,
    pub metered_bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_lock() {
        assert_eq!(ConnState::Disconnected.toggle_target(), Some(ConnState::Connecting));
        assert_eq!(ConnState::Connected.toggle_target(), Some(ConnState::Disconnecting));
        assert_eq!(ConnState::Connecting.toggle_target(), None);
        assert_eq!(ConnState::Disconnecting.toggle_target(), None);
        assert!(ConnState::Connecting.is_transitioning());
    }
}
