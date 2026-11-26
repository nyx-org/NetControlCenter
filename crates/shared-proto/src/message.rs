//! Request / response / event envelopes.

use crate::inspector::{AdapterInfo, ProbeKind, ProbeResult};
use crate::policy::{HostAdapterInfo, NicConfig, NicId, PolicySet, ProcUpstream, Steer};
use crate::telemetry::{ProcessRow, RouteLogEntry, TelemetryTick};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Request {
    Ping { nonce: u64 },
    /// Start the data plane (routes, WFP, Wintun).
    Connect,
    /// Tear everything down cleanly.
    Disconnect,
    /// Emergency: remove all routes/filters immediately.
    FlushRoutes,
    GetPolicy,
    SetPolicy(Box<PolicySet>),
    /// Per-process steering, upstream selection and rate caps (KB/s, 0 = unlimited).
    SetProcessControl { exe: String, steer: Steer, upstream: ProcUpstream, rx_cap_kbps: u32, tx_cap_kbps: u32 },
    ResetStats { nic: NicId },
    ListAdapters,
    DiscoverHostAdapters,
    AddNicSource(NicConfig),
    RemoveNicSource { id: NicId },
    RenameNicSource { id: NicId, custom_alias: String },
    RunProbe { nic: NicId, kind: ProbeKind },
    SetTelemetryInterval { interval_ms: u32 },
    Subscribe,
    DumpFlightRecorder,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Response {
    Pong { nonce: u64 },
    Ok,
    Policy(Box<PolicySet>),
    Adapters(Vec<AdapterInfo>),
    HostAdapters(Vec<HostAdapterInfo>),
    Probe(ProbeResult),
    FlightRecorder { count: usize, jsonl: String },
    Error { code: u32, message: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Event {
    Telemetry(TelemetryTick),
    Log(RouteLogEntry),
    Processes(Vec<ProcessRow>),
    AdaptersChanged(Vec<AdapterInfo>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{decode_frame, encode_frame, FrameFlags};
    use crate::telemetry::ConnState;

    #[test]
    fn policy_roundtrip() {
        let p = PolicySet { revision: 7, ..PolicySet::default() };
        let f = encode_frame(FrameFlags::default(), &Request::SetPolicy(Box::new(p.clone()))).unwrap();
        let (m, _, _): (Request, _, _) = decode_frame(&f).unwrap();
        assert_eq!(m, Request::SetPolicy(Box::new(p)));
    }

    #[test]
    fn event_roundtrip() {
        use crate::policy::LinkClass;
        use crate::telemetry::{NicSample, NicSteeringRole, SparklineMarker};
        let t = TelemetryTick {
            unix_ms: 1,
            state: ConnState::Connected,
            nics: vec![NicSample {
                nic: NicId(1),
                class: LinkClass::Unmetered,
                rx_bps: 100,
                tx_bps: 50,
                rx_total: 1000,
                tx_total: 500,
                latency_ms: Some(15.0),
                gateway_rtt_ms: Some(2.0),
                wan_rtt_ms: Some(15.0),
                loss_pct: 0.0,
                up: true,
                steering_role: NicSteeringRole::ActivePrimary,
            }],
            markers: vec![SparklineMarker {
                unix_ms: 1,
                recovery: false,
                label: "FAILOVER: Wi-Fi -> Ethernet".into(),
            }],
        };
        let f = encode_frame(FrameFlags(FrameFlags::EVENT), &Event::Telemetry(t.clone())).unwrap();
        let (m, fl, _): (Event, _, _) = decode_frame(&f).unwrap();
        assert_eq!(m, Event::Telemetry(t));
        assert!(fl.contains(FrameFlags::EVENT));
    }

    #[test]
    fn host_discovery_and_source_roundtrip() {
        use crate::policy::{LinkClass, NicRole, NicShaping};
        let reqs = [
            Request::DiscoverHostAdapters,
            Request::AddNicSource(NicConfig {
                id: NicId(4),
                name: "Realtek 2.5GbE".into(),
                custom_alias: "Office LAN".into(),
                adapter_guid: "{GUID-4}".into(),
                probe_wan_target: "1.1.1.1".into(),
                kill_switch_strict: true,
                priority_rank: 2,
                lb_weight: 40,
                is_metered: false,
                enabled: true,
                class: LinkClass::Unmetered,
                role: NicRole::Primary,
                spillover_kbps: 0,
                shaping: NicShaping::default(),
            }),
            Request::RemoveNicSource { id: NicId(4) },
            Request::RenameNicSource { id: NicId(1), custom_alias: "Home Fiber".into() },
            Request::SetTelemetryInterval { interval_ms: 100 },
            Request::DumpFlightRecorder,
        ];
        for req in reqs {
            let f = encode_frame(FrameFlags::default(), &req).unwrap();
            let (m, _, _): (Request, _, _) = decode_frame(&f).unwrap();
            assert_eq!(m, req);
        }

        let resp = Response::HostAdapters(vec![HostAdapterInfo {
            if_index: 12,
            adapter_guid: "{GUID-1}".into(),
            windows_friendly_name: "Wi-Fi".into(),
            hardware_description: "Intel Wi-Fi 6E".into(),
            mac_address: "02:00:00:00:00:01".into(),
            ipv4_addr: Some([192, 168, 1, 42]),
            gateway_ipv4: Some([192, 168, 1, 1]),
            link_speed_mbps: 1201,
            is_up: true,
            kind_label: "Wi-Fi".into(),
            is_virtual: false,
        }]);
        let rf = encode_frame(FrameFlags(FrameFlags::RESPONSE), &resp).unwrap();
        let (rm, _, _): (Response, _, _) = decode_frame(&rf).unwrap();
        assert_eq!(rm, resp);
    }

    #[test]
    fn process_control_roundtrip() {
        for steer in [Steer::Auto, Steer::AutoEco, Steer::Pin(NicId(2)), Steer::Bypass, Steer::Block] {
            let r = Request::SetProcessControl { exe: "a.exe".into(), steer, upstream: ProcUpstream::Direct, rx_cap_kbps: 5, tx_cap_kbps: 6 };
            let f = encode_frame(FrameFlags::default(), &r).unwrap();
            let (m, _, _): (Request, _, _) = decode_frame(&f).unwrap();
            assert_eq!(m, r);
        }
    }
}
