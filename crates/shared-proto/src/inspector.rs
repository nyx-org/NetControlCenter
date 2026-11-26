//! Adapter inspector data (hardware details, probes).

use crate::policy::{LinkClass, NicId};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaKind {
    Wifi,
    Ethernet,
    UsbTether,
    Other,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WifiDetails {
    pub ssid: String,
    pub bssid: String,
    pub signal_quality: u8,
    pub rssi_dbm: i32,
    pub channel: u32,
    pub rx_rate_kbps: u32,
    pub tx_rate_kbps: u32,
    pub phy: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub nic: NicId,
    pub name: String,
    pub description: String,
    pub mac: [u8; 6],
    pub media: MediaKind,
    pub class: LinkClass,
    pub if_index: u32,
    pub mtu: u32,
    pub link_speed_bps: u64,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
    pub wifi: Option<WifiDetails>,
}

impl AdapterInfo {
    pub fn mac_string(&self) -> String {
        self.mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProbeKind {
    /// Idle latency (ICMP/TCP-connect RTT).
    Latency,
    /// Latency under saturating load.
    Bufferbloat,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub nic: NicId,
    pub kind: ProbeKind,
    pub samples: u32,
    pub min_ms: f32,
    pub avg_ms: f32,
    pub p95_ms: f32,
    pub max_ms: f32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    /// Loaded-minus-idle p95 delta; present for bufferbloat only.
    pub bloat_ms: Option<f32>,
}

impl ProbeResult {
    /// Letter grade for bufferbloat delta (DSLReports-style thresholds).
    pub fn bloat_grade(&self) -> Option<char> {
        self.bloat_ms.map(|b| match b {
            x if x < 5.0 => 'A',
            x if x < 30.0 => 'B',
            x if x < 60.0 => 'C',
            x if x < 200.0 => 'D',
            _ => 'F',
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades() {
        let mut p = ProbeResult {
            nic: NicId(1), kind: ProbeKind::Bufferbloat, samples: 10, min_ms: 1.0, avg_ms: 2.0,
            p95_ms: 3.0, max_ms: 4.0, jitter_ms: 0.5, loss_pct: 0.0, bloat_ms: Some(4.9),
        };
        assert_eq!(p.bloat_grade(), Some('A'));
        p.bloat_ms = Some(250.0);
        assert_eq!(p.bloat_grade(), Some('F'));
        p.bloat_ms = None;
        assert_eq!(p.bloat_grade(), None);
    }
}
