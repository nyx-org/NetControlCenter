//! Named Pipe IPC server (`\\.\pipe\NetControlCenter_IPC_v1`), live packet pump, and telemetry loop.
//!
//! Creates pipe instances with SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)` so standard-user
//! `net-ui.exe` clients can talk to the elevated `LocalSystem` / Administrator `net-daemon.exe`.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use shared_proto::codec::{encode_frame, FrameDecoder, FrameFlags};
use shared_proto::inspector::{AdapterInfo, MediaKind, ProbeResult, WifiDetails};
use shared_proto::message::{Event, Request, Response};
use shared_proto::policy::{
    HostAdapterInfo, LinkClass, MatchKind, NicId, NicPolicy, NicRole, NicShaping, PolicySet,
    ProcUpstream, ProcessRule, Steer,
};
use shared_proto::telemetry::{
    ConnState, LogCategory, LogLevel, NicSample, ProcessRow, RouteLogEntry, SparklineMarker,
    TelemetryTick,
};
use shared_proto::PIPE_NAME;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ServerOptions;
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex, Notify};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

use crate::egress::binder::NicBinding;
use crate::egress::upstream::install_upstream_bypass_route;
use crate::engine::htb_shaper::HtbShaper;
use crate::engine::router::{MultiWanRouter, SteerDecision};
use crate::engine::stack::{
    is_ipv4_tcp_syn, is_non_routable_noise_dest, parse_ipv4_5tuple, parse_ipv4_udp_datagram,
    EgressHealthTracker, RxBytesHook, TcpStackEngine, UdpNatTable, DATA_PLANE_STALL_THRESHOLD,
};
use crate::inspector::host_adapters::{discover_host_adapters, is_excluded_adapter};
use crate::inspector::pid_resolver::{PidResolver, Proto, SocketKey};
use crate::probe::health::{DualHopProber, NicHealthMetrics};
use crate::safety::persistence::{FlightRecorder, PolicyStore};
use crate::safety::route_guard::{
    configure_wintun_dns_servers, configure_wintun_static_ipv4, flush_dns_resolver_cache,
    RouteGuard, WINTUN_DNS_SERVERS,
};
use crate::tun::adapter::{TunSession, WintunLibrary};
use crate::tun::wfp_dns::WfpGuard;

/// Grants full control to LocalSystem (`SY`) and Builtin Admins (`BA`), and R/W to Authenticated Users (`AU`).
pub const IPC_PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("SDDL security descriptor creation failed: {0}")]
    SecurityDescriptor(String),
    #[error("named pipe I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// RAII wrapper holding a Windows `SECURITY_ATTRIBUTES` + heap-allocated `PSECURITY_DESCRIPTOR`.
pub struct PipeSecurityAttributes {
    sa: SECURITY_ATTRIBUTES,
    sd: PSECURITY_DESCRIPTOR,
}

// SAFETY: `PSECURITY_DESCRIPTOR` points to an immutable self-relative security descriptor freed on Drop.
unsafe impl Send for PipeSecurityAttributes {}
// SAFETY: read-only security descriptor passed by pointer during `CreateNamedPipeW`.
unsafe impl Sync for PipeSecurityAttributes {}

impl PipeSecurityAttributes {
    pub fn from_sddl(sddl: &str) -> Result<Self, IpcError> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is NUL-terminated UTF-16; `sd` is allocated by Windows and freed in `Drop`.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &raw mut sd,
                None,
            )
            .map_err(|e| IpcError::SecurityDescriptor(e.to_string()))?;
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        Ok(Self { sa, sd })
    }

    pub fn as_raw_ptr(&mut self) -> *mut c_void {
        (&raw mut self.sa).cast()
    }
}

impl Drop for PipeSecurityAttributes {
    fn drop(&mut self) {
        if !self.sd.0.is_null() {
            // SAFETY: `self.sd.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                let _ = LocalFree(HLOCAL(self.sd.0));
            }
            self.sd.0 = std::ptr::null_mut();
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn flow_hash_5tuple(key: &SocketKey) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |acc: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *acc ^= b as u64;
            *acc = acc.wrapping_mul(0x0100_0000_01b3);
        }
    };
    match key.src_ip {
        IpAddr::V4(v4) => mix(&mut h, &v4.octets()),
        IpAddr::V6(v6) => mix(&mut h, &v6.octets()),
    }
    match key.dst_ip {
        IpAddr::V4(v4) => mix(&mut h, &v4.octets()),
        IpAddr::V6(v6) => mix(&mut h, &v6.octets()),
    }
    mix(&mut h, &key.src_port.to_be_bytes());
    mix(&mut h, &key.dst_port.to_be_bytes());
    h
}

fn parse_mac_bytes(mac: &str) -> [u8; 6] {
    let mut out = [0u8; 6];
    for (idx, part) in mac.split(':').take(6).enumerate() {
        out[idx] = u8::from_str_radix(part, 16).unwrap_or(0);
    }
    out
}

fn host_to_adapter_info(h: &HostAdapterInfo, policy: Option<&NicPolicy>) -> AdapterInfo {
    let low = h.kind_label.to_ascii_lowercase();
    let media = if low.contains("wi-fi") || low.contains("wifi") {
        MediaKind::Wifi
    } else if low.contains("usb") {
        MediaKind::UsbTether
    } else if low.contains("ethernet") {
        MediaKind::Ethernet
    } else {
        MediaKind::Other
    };
    let wifi = if media == MediaKind::Wifi && h.kind_label.contains('·') {
        Some(WifiDetails {
            ssid: h.kind_label.clone(),
            bssid: String::new(),
            signal_quality: 0,
            rssi_dbm: 0,
            channel: 0,
            rx_rate_kbps: 0,
            tx_rate_kbps: 0,
            phy: String::new(),
        })
    } else {
        None
    };
    AdapterInfo {
        nic: policy.map(|p| p.id).unwrap_or(NicId(h.if_index as u64)),
        name: policy
            .filter(|p| !p.custom_alias.trim().is_empty())
            .map(|p| p.custom_alias.clone())
            .unwrap_or_else(|| h.windows_friendly_name.clone()),
        description: h.hardware_description.clone(),
        mac: parse_mac_bytes(&h.mac_address),
        media,
        class: policy.map(|p| p.class).unwrap_or(LinkClass::Unmetered),
        if_index: h.if_index,
        mtu: 1500,
        link_speed_bps: h.link_speed_mbps.saturating_mul(1_000_000),
        ipv4: h
            .ipv4_addr
            .map(|ip| vec![format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])])
            .unwrap_or_default(),
        ipv6: Vec::new(),
        gateway: h
            .gateway_ipv4
            .map(|gw| format!("{}.{}.{}.{}", gw[0], gw[1], gw[2], gw[3])),
        dns: Vec::new(),
        wifi,
    }
}

fn match_process_rule(rules: &[ProcessRule], exe_name: &str, exe_path: &str) -> Steer {
    let name_lc = exe_name.to_ascii_lowercase();
    let path_lc = exe_path.to_ascii_lowercase();
    for r in rules.iter().filter(|r| r.enabled) {
        let pat_lc = r.pattern.to_ascii_lowercase();
        match r.kind {
            MatchKind::ExeName if name_lc == pat_lc => return r.action,
            MatchKind::PathPrefix if path_lc.starts_with(&pat_lc) => return r.action,
            _ => {}
        }
    }
    Steer::Auto
}

fn nic_matches_host(nic: &NicPolicy, host: &HostAdapterInfo) -> bool {
    if !nic.adapter_guid.is_empty() && !host.adapter_guid.is_empty() {
        nic.adapter_guid.eq_ignore_ascii_case(&host.adapter_guid)
    } else {
        nic.id.0 == host.if_index as u64
    }
}

/// Prunes stale NDIS shims from persisted policies and auto-seeds usable UP gateway-bearing
/// non-virtual NICs with sequential priorities (`P1, P2, ...`) when needed.
pub fn reconcile_policy_with_host_adapters(
    policy: &mut PolicySet,
    hosts: &[HostAdapterInfo],
) -> bool {
    let initial_len = policy.nics.len();
    policy.nics.retain(|nic| {
        if is_excluded_adapter(0, &nic.name, "", None) {
            return false;
        }
        if !hosts.is_empty() {
            return hosts.iter().any(|h| nic_matches_host(nic, h));
        }
        true
    });
    let mut changed = policy.nics.len() != initial_len;

    let has_usable_gateway_nic = policy.nics.iter().any(|nic| {
        hosts.iter().any(|h| {
            nic_matches_host(nic, h) && h.is_up && !h.is_virtual && h.gateway_ipv4.is_some()
        })
    });

    if policy.nics.is_empty() || !has_usable_gateway_nic {
        let candidates: Vec<&HostAdapterInfo> = hosts
            .iter()
            .filter(|h| h.is_up && !h.is_virtual && h.gateway_ipv4.is_some())
            .collect();

        if !candidates.is_empty() {
            let mut next_rank: u8 = policy
                .nics
                .iter()
                .map(|n| n.priority_rank)
                .max()
                .unwrap_or(0)
                .saturating_add(1);

            for host in candidates {
                if policy.nics.iter().any(|n| nic_matches_host(n, host)) {
                    continue;
                }
                let rank = next_rank;
                next_rank = next_rank.saturating_add(1);
                let is_metered = host.kind_label.eq_ignore_ascii_case("USB Tethering");
                policy.nics.push(NicPolicy {
                    id: NicId(host.if_index as u64),
                    name: host.windows_friendly_name.clone(),
                    custom_alias: String::new(),
                    adapter_guid: host.adapter_guid.clone(),
                    probe_wan_target: "1.1.1.1".to_owned(),
                    kill_switch_strict: policy.kill_switch_strict,
                    priority_rank: rank,
                    lb_weight: 50,
                    is_metered,
                    enabled: true,
                    class: if is_metered {
                        LinkClass::Metered
                    } else {
                        LinkClass::Unmetered
                    },
                    role: if rank == 1 {
                        NicRole::Primary
                    } else {
                        NicRole::Backup
                    },
                    spillover_kbps: 0,
                    shaping: NicShaping::default(),
                });
                changed = true;
            }
        }
    }

    // Normalize duplicate priority ranks if any pre-existing entries all shared rank 1.
    if policy.nics.len() > 1 {
        let all_same_rank = policy
            .nics
            .first()
            .is_some_and(|first| policy.nics.iter().all(|n| n.priority_rank == first.priority_rank));
        if all_same_rank {
            for (idx, nic) in policy.nics.iter_mut().enumerate() {
                nic.priority_rank = (idx as u8).saturating_add(1);
                nic.role = if idx == 0 {
                    NicRole::Primary
                } else {
                    NicRole::Backup
                };
            }
            changed = true;
        }
    }

    changed
}

#[derive(Debug, Clone, Default)]
struct ProcessRuntime {
    pid: u32,
    name: String,
    exe_path: String,
    active_nic: Option<NicId>,
    connections: u32,
    unmetered_bytes: u64,
    metered_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct ProcessControlOverride {
    steer: Option<Steer>,
    upstream: ProcUpstream,
    rx_cap_kbps: u32,
    tx_cap_kbps: u32,
}

struct ActiveDataPlane {
    shutdown: Arc<AtomicBool>,
    torn_down: bool,
    route_guard: Arc<Mutex<RouteGuard>>,
    nat_table: Arc<UdpNatTable>,
    wfp_guard: Option<WfpGuard>,
    tun_session: Option<TunSession>,
    pid_resolver: Option<Arc<PidResolver>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ActiveDataPlane {
    fn teardown(&mut self) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;
        self.shutdown.store(true, Ordering::Release);
        if let Some(tun) = self.tun_session.as_mut() {
            tun.signal_stop();
        }
        self.nat_table.clear();
        for task in self.tasks.drain(..) {
            task.abort();
        }
        drop(self.tun_session.take());
        drop(self.pid_resolver.take());
        drop(self.wfp_guard.take());
        let mut guard = self.route_guard.lock();
        let _ = guard.emergency_teardown();
    }
}

impl Drop for ActiveDataPlane {
    fn drop(&mut self) {
        self.teardown();
    }
}

type NicBindingEntry = (NicBinding, Option<Ipv4Addr>, u64);
type NicBindingMap = HashMap<NicId, NicBindingEntry>;

/// Shared daemon state serving both the live packet plane and Named Pipe IPC clients.
pub struct DaemonState {
    app_dir: PathBuf,
    exe_path: PathBuf,
    policy_store: PolicyStore,
    policy: RwLock<PolicySet>,
    conn_state: RwLock<ConnState>,
    shaper: Arc<HtbShaper>,
    prober: Arc<DualHopProber>,
    router: Mutex<MultiWanRouter>,
    flight_recorder: Arc<FlightRecorder>,
    live_pid_resolver: Arc<PidResolver>,
    proc_controls: DashMap<String, ProcessControlOverride>,
    proc_runtime: DashMap<u32, ProcessRuntime>,
    live_bindings: RwLock<NicBindingMap>,
    egress_health: Arc<EgressHealthTracker>,
    telemetry_interval_ms: AtomicU32,
    pending_markers: Mutex<Vec<SparklineMarker>>,
    events_tx: broadcast::Sender<Event>,
    data_plane: AsyncMutex<Option<ActiveDataPlane>>,
    emergency_route_guard: Arc<Mutex<Option<Arc<Mutex<RouteGuard>>>>>,
}

impl DaemonState {
    pub fn new(app_dir: PathBuf, exe_path: PathBuf, policy_store: PolicyStore) -> Arc<Self> {
        let hosts = discover_host_adapters().unwrap_or_default();
        Self::new_with_hosts(app_dir, exe_path, policy_store, &hosts)
    }

    pub fn new_with_hosts(
        app_dir: PathBuf,
        exe_path: PathBuf,
        policy_store: PolicyStore,
        hosts: &[HostAdapterInfo],
    ) -> Arc<Self> {
        let mut loaded_policy = match policy_store.load() {
            Ok(Some(p)) => p,
            Ok(None) => PolicySet::default(),
            Err(err) => {
                tracing::warn!(error = %err, "failed to load persisted policy; using defaults");
                PolicySet::default()
            }
        };

        if reconcile_policy_with_host_adapters(&mut loaded_policy, hosts) {
            loaded_policy.revision = loaded_policy.revision.saturating_add(1);
            if let Err(err) = policy_store.save(&loaded_policy) {
                tracing::warn!(error = %err, "failed to persist reconciled policy.json");
            }
        }

        let shaper = Arc::new(HtbShaper::new());
        for n in &loaded_policy.nics {
            shaper.set_nic_shaping(n.id, n.shaping);
        }

        let (events_tx, _) = broadcast::channel(512);
        Arc::new(Self {
            app_dir,
            exe_path,
            policy_store,
            policy: RwLock::new(loaded_policy),
            conn_state: RwLock::new(ConnState::Disconnected),
            shaper,
            prober: Arc::new(DualHopProber::new()),
            router: Mutex::new(MultiWanRouter::new()),
            flight_recorder: Arc::new(FlightRecorder::default()),
            live_pid_resolver: Arc::new(PidResolver::new(std::process::id())),
            proc_controls: DashMap::new(),
            proc_runtime: DashMap::new(),
            live_bindings: RwLock::new(HashMap::new()),
            egress_health: Arc::new(EgressHealthTracker::new()),
            telemetry_interval_ms: AtomicU32::new(250),
            pending_markers: Mutex::new(Vec::new()),
            events_tx,
            data_plane: AsyncMutex::new(None),
            emergency_route_guard: Arc::new(Mutex::new(None)),
        })
    }

    pub fn policy(&self) -> PolicySet {
        self.policy.read().clone()
    }

    pub fn conn_state(&self) -> ConnState {
        *self.conn_state.read()
    }

    pub fn telemetry_interval_ms(&self) -> u32 {
        self.telemetry_interval_ms.load(Ordering::Relaxed)
    }

    pub fn flight_recorder(&self) -> &Arc<FlightRecorder> {
        &self.flight_recorder
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<Event> {
        self.events_tx.subscribe()
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_log(
        &self,
        level: LogLevel,
        category: LogCategory,
        pid: u32,
        process: impl Into<String>,
        remote: impl Into<String>,
        decision: impl Into<String>,
        nic: Option<NicId>,
    ) {
        let entry = RouteLogEntry {
            unix_ms: now_unix_ms(),
            level,
            category,
            pid,
            process: process.into(),
            remote: remote.into(),
            decision: decision.into(),
            nic,
        };
        self.flight_recorder.record(entry.clone());
        let _ = self.events_tx.send(Event::Log(entry));
    }

    fn resolve_nic_binding_map(&self) -> NicBindingMap {
        let pol = self.policy.read().clone();
        let Ok(hosts) = discover_host_adapters() else {
            return HashMap::new();
        };

        let mut map = HashMap::new();
        for n in &pol.nics {
            let found = hosts.iter().find(|h| {
                (!n.adapter_guid.is_empty() && h.adapter_guid.eq_ignore_ascii_case(&n.adapter_guid))
                    || h.if_index as u64 == n.id.0
            });
            if let Some(h) = found {
                if h.is_up {
                    if let Some(ip) = h.ipv4_addr {
                        let gw = h.gateway_ipv4.map(Ipv4Addr::from);
                        let mut raw_luid = NET_LUID_LH::default();
                        // SAFETY: converts valid interface index into kernel `NET_LUID_LH`.
                        let luid =
                            if unsafe { ConvertInterfaceIndexToLuid(h.if_index, &mut raw_luid) }
                                == NO_ERROR
                            {
                                // SAFETY: `Value` reads the 64-bit union field of `NET_LUID_LH`.
                                unsafe { raw_luid.Value }
                            } else {
                                0
                            };
                        map.insert(
                            n.id,
                            (
                                NicBinding {
                                    if_index: h.if_index,
                                    local_ip: IpAddr::V4(Ipv4Addr::from(ip)),
                                },
                                gw,
                                luid,
                            ),
                        );
                    }
                }
            }
        }
        *self.live_bindings.write() = map.clone();
        map
    }

    fn latest_nic_binding(&self, nic: NicId) -> Option<NicBindingEntry> {
        self.live_bindings.read().get(&nic).copied()
    }

    fn best_fallback_binding(
        &self,
        pol: &PolicySet,
        exclude_nic: NicId,
        allow_metered: bool,
        health_snap: &HashMap<NicId, NicHealthMetrics>,
    ) -> Option<(NicId, NicBinding)> {
        let bindings = self.live_bindings.read();
        let mut candidates: Vec<&NicPolicy> = pol
            .nics
            .iter()
            .filter(|n| {
                n.id != exclude_nic
                    && n.enabled
                    && n.role != NicRole::Disabled
                    && (allow_metered || !n.is_metered)
                    && health_snap.get(&n.id).map_or(true, |m| m.up)
            })
            .collect();
        candidates.sort_by_key(|n| (n.priority_rank, n.id.0));
        for n in candidates {
            if let Some((binding, _, _)) = bindings.get(&n.id) {
                return Some((n.id, *binding));
            }
        }
        None
    }

    /// Attributes `bytes` of TX or RX traffic for `pid` on `nic` to metered or unmetered totals.
    pub fn record_proc_bytes(&self, pid: u32, nic: NicId, bytes: u64) {
        if pid == 0 || bytes == 0 {
            return;
        }
        let is_metered = self
            .policy
            .read()
            .nics
            .iter()
            .find(|n| n.id == nic)
            .is_some_and(|n| n.is_metered);
        if let Some(mut rt) = self.proc_runtime.get_mut(&pid) {
            rt.active_nic = Some(nic);
            if is_metered {
                rt.metered_bytes = rt.metered_bytes.saturating_add(bytes);
            } else {
                rt.unmetered_bytes = rt.unmetered_bytes.saturating_add(bytes);
            }
        }
    }

    pub fn current_adapter_infos(&self) -> Vec<AdapterInfo> {
        let pol = self.policy.read().clone();
        let Ok(hosts) = discover_host_adapters() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for p in &pol.nics {
            if let Some(h) = hosts.iter().find(|h| {
                (!p.adapter_guid.is_empty() && h.adapter_guid.eq_ignore_ascii_case(&p.adapter_guid))
                    || h.if_index as u64 == p.id.0
            }) {
                out.push(host_to_adapter_info(h, Some(p)));
            }
        }
        if out.is_empty() {
            for h in hosts.iter().take(4) {
                out.push(host_to_adapter_info(h, None));
            }
        }
        out
    }

    pub fn build_telemetry_tick(&self) -> TelemetryTick {
        let pol = self.policy.read().clone();
        let state = *self.conn_state.read();
        let health_snap = self.prober.snapshot();
        let router = self.router.lock();
        let now = Instant::now();

        let nics = pol
            .nics
            .iter()
            .map(|n| {
                let st = self.shaper.nic_stats(n.id);
                let h = health_snap.get(&n.id);
                let role = router.steering_role_for(&pol, n, &health_snap, now);
                NicSample {
                    nic: n.id,
                    class: n.class,
                    rx_bps: st.rx_bps,
                    tx_bps: st.tx_bps,
                    rx_total: st.rx_bytes,
                    tx_total: st.tx_bytes,
                    latency_ms: h.and_then(|m| m.wan_rtt_ms),
                    gateway_rtt_ms: h.and_then(|m| m.gateway_rtt_ms),
                    wan_rtt_ms: h.and_then(|m| m.wan_rtt_ms),
                    loss_pct: h.map(|m| m.loss_pct).unwrap_or(0.0),
                    up: h.map(|m| m.up).unwrap_or(n.enabled),
                    steering_role: role,
                }
            })
            .collect();

        let markers = std::mem::take(&mut *self.pending_markers.lock());
        TelemetryTick {
            unix_ms: now_unix_ms(),
            state,
            nics,
            markers,
        }
    }

    pub fn build_process_rows(&self) -> Vec<ProcessRow> {
        let pol = self.policy.read().clone();
        let default_nic = self
            .router
            .lock()
            .active_primary()
            .or_else(|| pol.nics.iter().find(|n| n.enabled).map(|n| n.id));
        let mut by_pid: HashMap<u32, ProcessRow> = HashMap::new();

        for entry in &self.proc_runtime {
            let rt = entry.value();
            let st = self.shaper.pid_stats(rt.pid);
            let ctrl = self
                .proc_controls
                .get(&rt.name.to_ascii_lowercase())
                .map(|c| *c);
            let steer = ctrl
                .and_then(|c| c.steer)
                .unwrap_or_else(|| match_process_rule(&pol.rules, &rt.name, &rt.exe_path));
            let upstream = ctrl.map(|c| c.upstream).unwrap_or(ProcUpstream::Inherit);
            let (rx_cap_kbps, tx_cap_kbps) = ctrl
                .map(|c| (c.rx_cap_kbps, c.tx_cap_kbps))
                .unwrap_or((0, 0));

            by_pid.insert(
                rt.pid,
                ProcessRow {
                    pid: rt.pid,
                    name: rt.name.clone(),
                    tx_bps: st.tx_bps,
                    rx_bps: st.rx_bps,
                    connections: rt.connections,
                    steer,
                    upstream,
                    active_nic: rt.active_nic,
                    rx_cap_kbps,
                    tx_cap_kbps,
                    unmetered_bytes: rt.unmetered_bytes,
                    metered_bytes: rt.metered_bytes,
                },
            );
        }

        for (pid, exe_name, exe_path, socket_count) in
            self.live_pid_resolver.enumerate_active_socket_processes()
        {
            if let Some(existing) = by_pid.get_mut(&pid) {
                existing.connections = existing.connections.max(socket_count);
                if existing.active_nic.is_none() {
                    existing.active_nic = default_nic;
                }
                continue;
            }
            let st = self.shaper.pid_stats(pid);
            let ctrl = self
                .proc_controls
                .get(&exe_name.to_ascii_lowercase())
                .map(|c| *c);
            let steer = ctrl
                .and_then(|c| c.steer)
                .unwrap_or_else(|| match_process_rule(&pol.rules, &exe_name, &exe_path));
            let upstream = ctrl.map(|c| c.upstream).unwrap_or(ProcUpstream::Inherit);
            let (rx_cap_kbps, tx_cap_kbps) = ctrl
                .map(|c| (c.rx_cap_kbps, c.tx_cap_kbps))
                .unwrap_or((0, 0));

            by_pid.insert(
                pid,
                ProcessRow {
                    pid,
                    name: exe_name,
                    tx_bps: st.tx_bps,
                    rx_bps: st.rx_bps,
                    connections: socket_count,
                    steer,
                    upstream,
                    active_nic: default_nic,
                    rx_cap_kbps,
                    tx_cap_kbps,
                    unmetered_bytes: 0,
                    metered_bytes: 0,
                },
            );
        }

        let mut rows: Vec<ProcessRow> = by_pid.into_values().collect();
        rows.sort_by(|a, b| {
            (b.rx_bps + b.tx_bps)
                .cmp(&(a.rx_bps + a.tx_bps))
                .then_with(|| b.connections.cmp(&a.connections))
                .then_with(|| a.name.cmp(&b.name))
                .then(a.pid.cmp(&b.pid))
        });
        rows
    }

    /// Starts the live data plane (`Wintun -> PidResolver -> Router -> HtbShaper -> TcpStackEngine/UdpNatTable -> Binder/Upstream`).
    pub async fn connect_data_plane(self: &Arc<Self>) -> Result<(), String> {
        let mut dp_guard = self.data_plane.lock().await;
        if dp_guard.is_some() {
            *self.conn_state.write() = ConnState::Connected;
            return Ok(());
        }

        *self.conn_state.write() = ConnState::Connecting;

        let lib = match WintunLibrary::load_verified(&self.app_dir) {
            Ok(l) => l,
            Err(e) => {
                *self.conn_state.write() = ConnState::Disconnected;
                return Err(format!("Wintun load failed: {e}"));
            }
        };

        let mut tun = match TunSession::start(lib, "NetControlCenter", "NetControlCenter", None) {
            Ok(t) => t,
            Err(e) => {
                *self.conn_state.write() = ConnState::Disconnected;
                return Err(format!("Wintun session start failed: {e}"));
            }
        };

        let mut wfp_guard = match WfpGuard::open_dynamic("NetControlCenter Dynamic Session") {
            Ok(w) => w,
            Err(e) => {
                *self.conn_state.write() = ConnState::Disconnected;
                return Err(format!("WFP open_dynamic failed: {e}"));
            }
        };

        let pol = self.policy.read().clone();
        let nic_bindings = self.resolve_nic_binding_map();
        let physical_luids: Vec<u64> = nic_bindings
            .values()
            .map(|(_, _, luid)| *luid)
            .filter(|&l| l != 0)
            .collect();

        if pol.dns_leak_protection {
            if let Err(e) = wfp_guard.install_dns_leak_guard(
                &self.exe_path,
                tun.interface_luid(),
                &physical_luids,
            ) {
                *self.conn_state.write() = ConnState::Disconnected;
                return Err(format!("WFP DNS leak guard failed: {e}"));
            }
        }
        if let Err(e) = wfp_guard.install_ipv6_bypass_and_dns_guard(&self.exe_path) {
            *self.conn_state.write() = ConnState::Disconnected;
            return Err(format!("WFP IPv6 bypass/DNS guard failed: {e}"));
        }
        for rule in pol
            .rules
            .iter()
            .filter(|r| r.enabled && r.action == Steer::Bypass)
        {
            let _ = wfp_guard.install_bypass_redirect_v4(
                Steer::Bypass,
                Path::new(&rule.pattern),
                None,
            );
        }

        if let Err(e) = configure_wintun_static_ipv4(tun.interface_luid()) {
            *self.conn_state.write() = ConnState::Disconnected;
            return Err(format!("Wintun static IPv4 assignment failed: {e}"));
        }
        if let Err(e) = configure_wintun_dns_servers(tun.interface_luid(), WINTUN_DNS_SERVERS) {
            tracing::warn!(error = %e, "SetInterfaceDnsSettings on Wintun failed");
        }
        let _ = flush_dns_resolver_cache();

        let mut route_guard = RouteGuard::new();
        if let Some((_binding, Some(gw), luid)) = nic_bindings.values().next() {
            let _ = install_upstream_bypass_route(&mut route_guard, &pol.upstream, *luid, *gw);
        }
        if let Err(e) = route_guard.install_split_default_routes(tun.interface_luid(), 5) {
            *self.conn_state.write() = ConnState::Disconnected;
            return Err(format!("RouteGuard split-default failed: {e}"));
        }

        let route_guard = Arc::new(Mutex::new(route_guard));
        *self.emergency_route_guard.lock() = Some(Arc::clone(&route_guard));

        let mut resolver = PidResolver::new(std::process::id());
        if let Err(e) = resolver.start_etw("NetControlCenter_ETW_v1") {
            tracing::warn!(error = %e, "ETW start failed; falling back to IP Helper lookups");
        }
        let resolver = Arc::new(resolver);

        let shutdown = Arc::new(AtomicBool::new(false));
        self.egress_health.reset_all();
        let rx_hook_state = Arc::clone(self);
        let rx_hook: RxBytesHook = Arc::new(move |pid, nic, bytes| {
            rx_hook_state.record_proc_bytes(pid, nic, bytes);
        });
        let nat_table = Arc::new(
            UdpNatTable::default()
                .with_shaper(Arc::clone(&self.shaper))
                .with_rx_hook(Arc::clone(&rx_hook)),
        );
        let reaper_task = nat_table.spawn_reaper(Arc::clone(&shutdown));

        let tcp_rst_queue = Arc::new(Mutex::new(Vec::<NicId>::new()));
        let probe_wakeup = Arc::new(Notify::new());

        let Some(mut ingress_rx) = tun.take_ingress_receiver() else {
            *self.conn_state.write() = ConnState::Disconnected;
            return Err("Wintun ingress receiver already taken".to_owned());
        };
        let egress_tx = tun.egress_sender();

        // Health probing + failover evaluation loop.
        let probe_state = Arc::clone(self);
        let probe_shutdown = Arc::clone(&shutdown);
        let probe_nat = Arc::clone(&nat_table);
        let probe_rst_queue = Arc::clone(&tcp_rst_queue);
        let task_probe_wakeup = Arc::clone(&probe_wakeup);
        let probe_task = tokio::spawn(async move {
            let mut prev_bindings: HashMap<NicId, NicBinding> = HashMap::new();
            while !probe_shutdown.load(Ordering::Acquire) {
                let cycle_start = Instant::now();
                let pol = probe_state.policy.read().clone();
                let state_for_bind = Arc::clone(&probe_state);
                let bindings = tokio::task::spawn_blocking(move || state_for_bind.resolve_nic_binding_map())
                    .await
                    .unwrap_or_default();
                let mut probe_handles = Vec::new();
                for n in pol.nics.iter().filter(|n| n.enabled) {
                    if let Some((binding, gw, _luid)) = bindings.get(&n.id) {
                        if prev_bindings
                            .get(&n.id)
                            .is_some_and(|old| *old != *binding)
                        {
                            probe_nat.evict_nic(n.id);
                        }
                        let prober = Arc::clone(&probe_state.prober);
                        let nic_id = n.id;
                        let b = *binding;
                        let gw_ip = *gw;
                        let wan_target = n.probe_wan_target.clone();
                        probe_handles.push(tokio::spawn(async move {
                            prober
                                .probe_nic_once(
                                    nic_id,
                                    b,
                                    gw_ip,
                                    &wan_target,
                                    Duration::from_millis(800),
                                )
                                .await;
                        }));
                    } else {
                        probe_state.prober.mark_interface_down(n.id);
                        probe_nat.evict_nic(n.id);
                    }
                }
                for h in probe_handles {
                    let _ = h.await;
                }
                prev_bindings = bindings
                    .iter()
                    .map(|(nic_id, (binding, _, _))| (*nic_id, *binding))
                    .collect();

                for stalled_nic in probe_state
                    .egress_health
                    .take_stalled_nics(DATA_PLANE_STALL_THRESHOLD)
                {
                    if let Some((binding, gw, _luid)) = bindings.get(&stalled_nic) {
                        let wan_target = pol
                            .nics
                            .iter()
                            .find(|n| n.id == stalled_nic)
                            .map(|n| n.probe_wan_target.as_str())
                            .unwrap_or("1.1.1.1");
                        probe_state
                            .prober
                            .probe_nic_once(
                                stalled_nic,
                                *binding,
                                *gw,
                                wan_target,
                                Duration::from_millis(800),
                            )
                            .await;
                    }
                    let verified_down = !bindings.contains_key(&stalled_nic)
                        || probe_state
                            .prober
                            .get(stalled_nic)
                            .map_or(true, |m| m.wan_rtt_ms.is_none());

                    if verified_down {
                        tracing::warn!(
                            nic = stalled_nic.0,
                            "data-plane egress stall confirmed; refreshing binding and penalizing NIC health"
                        );
                        probe_state.emit_log(
                            LogLevel::Warn,
                            LogCategory::Failover,
                            0,
                            "net-daemon",
                            "-",
                            format!("Data-plane egress stall confirmed on NIC {}", stalled_nic.0),
                            Some(stalled_nic),
                        );
                        probe_nat.evict_nic(stalled_nic);
                        probe_rst_queue.lock().push(stalled_nic);
                        probe_state.prober.record_probe_sample(stalled_nic, None, None);
                        probe_state.prober.record_probe_sample(stalled_nic, None, None);
                    } else {
                        tracing::debug!(
                            nic = stalled_nic.0,
                            "egress errors cleared after healthy WAN verification probe"
                        );
                    }
                }

                let health_snap = probe_state.prober.snapshot();
                let events = probe_state.router.lock().evaluate_health(
                    &pol,
                    &health_snap,
                    Instant::now(),
                    now_unix_ms(),
                );
                if events.active_primary_changed {
                    probe_nat.clear();
                    for mut rt in probe_state.proc_runtime.iter_mut() {
                        rt.active_nic = events.active_primary;
                    }
                }
                if !events.failed_nics_to_rst.is_empty() {
                    probe_rst_queue
                        .lock()
                        .extend(events.failed_nics_to_rst.iter().copied());
                }
                if !events.markers.is_empty() {
                    for m in &events.markers {
                        probe_state.emit_log(
                            if m.recovery {
                                LogLevel::Info
                            } else {
                                LogLevel::Alert
                            },
                            LogCategory::Failover,
                            0,
                            "net-daemon",
                            "-",
                            m.label.clone(),
                            events.active_primary,
                        );
                    }
                    probe_state.pending_markers.lock().extend(events.markers);
                }

                let interval = Duration::from_millis(
                    pol.multi_wan.probe_interval_ms.clamp(250, 1000) as u64,
                );
                let min_gap = Duration::from_millis(100);
                let since_start = cycle_start.elapsed();
                if since_start < min_gap {
                    tokio::time::sleep(min_gap - since_start).await;
                }
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = task_probe_wakeup.notified() => {}
                }
            }
        });

        // Live packet pipeline loop (`Wintun -> PidResolver -> Router -> HtbShaper -> TcpStackEngine/UdpNatTable`).
        let pkt_state = Arc::clone(self);
        let pkt_shutdown = Arc::clone(&shutdown);
        let pkt_resolver = Arc::clone(&resolver);
        let pkt_nat = Arc::clone(&nat_table);
        let pkt_rst_queue = Arc::clone(&tcp_rst_queue);
        let pkt_rx_hook = Arc::clone(&rx_hook);
        let pkt_probe_wakeup = Arc::clone(&probe_wakeup);
        let pkt_task = tokio::spawn(async move {
            let mut tcp_stack =
                TcpStackEngine::new_with_health(1500, Arc::clone(&pkt_state.egress_health))
                    .with_flight_recorder(Arc::clone(&pkt_state.flight_recorder))
                    .with_shaper(Arc::clone(&pkt_state.shaper))
                    .with_rx_hook(pkt_rx_hook)
                    .with_egress_fail_notify(Arc::clone(&pkt_probe_wakeup));
            let mut poll_tick = tokio::time::interval(Duration::from_millis(2));
            let mut logged_flows: HashMap<SocketKey, Instant> = HashMap::new();
            const FLOW_LOG_DEDUP_TTL: Duration = Duration::from_secs(10);

            while !pkt_shutdown.load(Ordering::Acquire) {
                {
                    let mut resets = pkt_rst_queue.lock();
                    for failed_nic in resets.drain(..) {
                        let _ = tcp_stack.flush_auto_smart_flows_for_nic(failed_nic);
                    }
                }

                tokio::select! {
                    maybe_pkt = ingress_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break; };
                        let Some((key, _offset)) = parse_ipv4_5tuple(&pkt) else { continue; };
                        if is_non_routable_noise_dest(key.dst_ip) {
                            continue;
                        }

                        if key.proto == Proto::Tcp && !is_ipv4_tcp_syn(&pkt) {
                            if let Some((flow_pid, flow_nic)) = tcp_stack.active_flow_meta(&key) {
                                let pkt_len = pkt.len() as u64;
                                if pkt_state.shaper.admit_tx(
                                    flow_nic,
                                    (flow_pid != 0).then_some(flow_pid),
                                    pkt_len,
                                ) {
                                    pkt_state.record_proc_bytes(flow_pid, flow_nic, pkt_len);
                                    if tcp_stack.push_existing_tcp_packet(pkt, &key).is_some() {
                                        while let Some(out_pkt) = tcp_stack.pop_egress_packet() {
                                            if let Some(tx) = &egress_tx {
                                                let _ = tx.try_send(out_pkt);
                                            }
                                        }
                                    }
                                }
                                continue;
                            }
                        }

                        let resolved = pkt_resolver.resolve_socket(key);
                        let (pid, exe_name, exe_path) = match resolved {
                            Some(r) => (r.pid, r.exe_name, r.exe_path),
                            None => (0, "system".to_owned(), String::new()),
                        };

                        let pol = pkt_state.policy.read().clone();
                        let steer = pkt_state
                            .proc_controls
                            .get(&exe_name.to_ascii_lowercase())
                            .and_then(|c| c.steer)
                            .unwrap_or_else(|| match_process_rule(&pol.rules, &exe_name, &exe_path));

                        let health_snap = pkt_state.prober.snapshot();
                        let bps_map: HashMap<NicId, u64> = pol
                            .nics
                            .iter()
                            .map(|n| {
                                let st = pkt_state.shaper.nic_stats(n.id);
                                (n.id, st.rx_bps + st.tx_bps)
                            })
                            .collect();

                        let now = Instant::now();
                        let decision = pkt_state.router.lock().select_nic(
                            &pol,
                            steer,
                            flow_hash_5tuple(&key),
                            &health_snap,
                            &bps_map,
                            now,
                        );

                        if logged_flows.len() > 4096 {
                            logged_flows.retain(|_, ts| now.saturating_duration_since(*ts) < FLOW_LOG_DEDUP_TTL);
                        }
                        let should_log = logged_flows
                            .get(&key)
                            .map_or(true, |ts| now.saturating_duration_since(*ts) >= FLOW_LOG_DEDUP_TTL);
                        let proto_tag = match (key.proto, key.dst_port) {
                            (Proto::Tcp, _) => "TCP",
                            (Proto::Udp, 53) => "UDP [DNS]",
                            (Proto::Udp, _) => "UDP",
                        };

                        let mut target_nic = match decision {
                            SteerDecision::Drop => {
                                if should_log {
                                    logged_flows.insert(key, now);
                                    pkt_state.emit_log(
                                        LogLevel::Warn,
                                        LogCategory::Steer,
                                        pid,
                                        &exe_name,
                                        format!("{}:{}", key.dst_ip, key.dst_port),
                                        format!("{proto_tag} blocked ({steer:?})"),
                                        None,
                                    );
                                }
                                continue;
                            }
                            SteerDecision::Bypass(Some(n)) | SteerDecision::Route(n) => n,
                            SteerDecision::Bypass(None) => continue,
                        };

                        let mut resolved_binding = pkt_state
                            .latest_nic_binding(target_nic)
                            .map(|(b, _, _)| b);
                        if resolved_binding.is_none() {
                            pkt_probe_wakeup.notify_one();
                            if matches!(steer, Steer::Auto | Steer::AutoEco) {
                                if let Some((fb_nic, fb_binding)) = pkt_state.best_fallback_binding(
                                    &pol,
                                    target_nic,
                                    steer != Steer::AutoEco,
                                    &health_snap,
                                ) {
                                    target_nic = fb_nic;
                                    resolved_binding = Some(fb_binding);
                                }
                            }
                        }

                        let nic_label = pol
                            .nics
                            .iter()
                            .find(|n| n.id == target_nic)
                            .map(|n| {
                                if n.custom_alias.trim().is_empty() {
                                    n.name.clone()
                                } else {
                                    n.custom_alias.clone()
                                }
                            })
                            .unwrap_or_else(|| format!("NIC{}", target_nic.0));

                        let Some(binding) = resolved_binding else {
                            if should_log {
                                logged_flows.insert(key, now);
                                pkt_state.emit_log(
                                    LogLevel::Warn,
                                    LogCategory::Steer,
                                    pid,
                                    &exe_name,
                                    format!("{}:{}", key.dst_ip, key.dst_port),
                                    format!("{proto_tag} dropped: no live binding for {nic_label}"),
                                    Some(target_nic),
                                );
                            }
                            continue;
                        };

                        if should_log {
                            logged_flows.insert(key, now);
                            let mode_note = if matches!(decision, SteerDecision::Bypass(_)) {
                                "bypass"
                            } else {
                                "steer"
                            };
                            pkt_state.emit_log(
                                LogLevel::Info,
                                LogCategory::Steer,
                                pid,
                                &exe_name,
                                format!("{}:{}", key.dst_ip, key.dst_port),
                                format!(
                                    "{proto_tag} {mode_note} -> {nic_label} ({})",
                                    binding.local_ip
                                ),
                                Some(target_nic),
                            );
                        }

                        if !pkt_state.shaper.admit_tx(target_nic, (pid != 0).then_some(pid), pkt.len() as u64) {
                            continue;
                        }

                        if pid != 0 {
                            pkt_state.proc_runtime.entry(pid).or_insert_with(|| ProcessRuntime {
                                pid,
                                name: exe_name.clone(),
                                exe_path: exe_path.clone(),
                                active_nic: Some(target_nic),
                                connections: 1,
                                unmetered_bytes: 0,
                                metered_bytes: 0,
                            });
                            pkt_state.record_proc_bytes(pid, target_nic, pkt.len() as u64);
                        }

                        match key.proto {
                            Proto::Tcp => {
                                let fallback_binding = if matches!(steer, Steer::Auto | Steer::AutoEco)
                                {
                                    pkt_state.best_fallback_binding(
                                        &pol,
                                        target_nic,
                                        steer != Steer::AutoEco,
                                        &health_snap,
                                    )
                                } else {
                                    None
                                };
                                tcp_stack.handle_tcp_packet_with_fallback(
                                    pkt,
                                    key,
                                    pid,
                                    target_nic,
                                    steer,
                                    binding,
                                    fallback_binding,
                                );
                                while let Some(out_pkt) = tcp_stack.pop_egress_packet() {
                                    if let Some(tx) = &egress_tx {
                                        let _ = tx.try_send(out_pkt);
                                    }
                                }
                            }
                            Proto::Udp => {
                                if let Some((_, payload)) = parse_ipv4_udp_datagram(&pkt) {
                                    match pkt_nat
                                        .forward_datagram(
                                            key,
                                            pid,
                                            target_nic,
                                            steer,
                                            binding,
                                            payload,
                                            egress_tx.clone(),
                                        )
                                        .await
                                    {
                                        Ok(()) => {
                                            pkt_state.egress_health.record_success(target_nic);
                                        }
                                        Err(err) => {
                                            pkt_state.egress_health.record_failure(target_nic);
                                            tracing::warn!(
                                                error = %err,
                                                dst = %key.dst_ip,
                                                dport = key.dst_port,
                                                "UDP NAT forward failed"
                                            );
                                            pkt_state.emit_log(
                                                LogLevel::Warn,
                                                LogCategory::Steer,
                                                pid,
                                                &exe_name,
                                                format!("{}:{}", key.dst_ip, key.dst_port),
                                                format!(
                                                    "UDP egress error ({}): {err}",
                                                    binding.local_ip
                                                ),
                                                Some(target_nic),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ = poll_tick.tick() => {
                        tcp_stack.poll_and_relay();
                        while let Some(out_pkt) = tcp_stack.pop_egress_packet() {
                            if let Some(tx) = &egress_tx {
                                let _ = tx.try_send(out_pkt);
                            }
                        }
                    }
                }
            }
        });

        *dp_guard = Some(ActiveDataPlane {
            shutdown,
            torn_down: false,
            route_guard,
            nat_table,
            wfp_guard: Some(wfp_guard),
            tun_session: Some(tun),
            pid_resolver: Some(resolver),
            tasks: vec![reaper_task, probe_task, pkt_task],
        });
        *self.conn_state.write() = ConnState::Connected;
        self.emit_log(
            LogLevel::Info,
            LogCategory::Steer,
            0,
            "net-daemon",
            "-",
            "Data plane connected (Wintun + WFP + RouteGuard active)",
            None,
        );
        Ok(())
    }

    /// Cleanly tears down all tasks, Wintun threads, WFP filters, and routes without holding async locks across blocking calls.
    pub async fn disconnect_data_plane(self: &Arc<Self>, emergency: bool) {
        *self.conn_state.write() = ConnState::Disconnecting;
        let maybe_dp = {
            let mut guard = self.data_plane.lock().await;
            guard.take()
        };

        if let Some(mut dp) = maybe_dp {
            dp.torn_down = true;
            tracing::info!(
                "disconnect [1/4]: aborting pkt_task/probe_task/reaper_task and clearing UDP NAT"
            );
            dp.shutdown.store(true, Ordering::Release);
            if let Some(tun) = dp.tun_session.as_mut() {
                tun.signal_stop();
            }
            dp.nat_table.clear();
            for task in &dp.tasks {
                task.abort();
            }
            for task in dp.tasks.drain(..) {
                let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
            }

            tracing::info!("disconnect [2/4]: closing Wintun session and ETW resolver");
            if let Some(tun) = dp.tun_session.take() {
                if tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::task::spawn_blocking(move || drop(tun)),
                )
                .await
                .is_err()
                {
                    tracing::warn!("timed out waiting for Wintun session shutdown");
                }
            }
            if let Some(resolver) = dp.pid_resolver.take() {
                if tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::task::spawn_blocking(move || drop(resolver)),
                )
                .await
                .is_err()
                {
                    tracing::warn!("timed out waiting for ETW resolver shutdown");
                }
            }

            tracing::info!("disconnect [3/4]: dropping WFP guard");
            if let Some(wfp) = dp.wfp_guard.take() {
                if tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::task::spawn_blocking(move || drop(wfp)),
                )
                .await
                .is_err()
                {
                    tracing::warn!("timed out waiting for WFP guard drop");
                }
            }

            tracing::info!("disconnect [4/4]: tearing down RouteGuard and flushing DNS cache");
            let rg = Arc::clone(&dp.route_guard);
            let emg = self.emergency_route_guard.lock().take();
            if tokio::time::timeout(
                Duration::from_secs(3),
                tokio::task::spawn_blocking(move || {
                    let _ = rg.lock().emergency_teardown();
                    if let Some(g) = emg {
                        let _ = g.lock().emergency_teardown();
                    }
                    let _ = flush_dns_resolver_cache();
                }),
            )
            .await
            .is_err()
            {
                tracing::warn!("timed out waiting for RouteGuard teardown");
            }
        } else {
            let standalone_emg = self.emergency_route_guard.lock().take();
            if let Some(guard) = standalone_emg {
                tracing::info!("disconnect [4/4]: tearing down standalone emergency RouteGuard");
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::task::spawn_blocking(move || {
                        let _ = guard.lock().emergency_teardown();
                        let _ = flush_dns_resolver_cache();
                    }),
                )
                .await;
            }
        }

        self.egress_health.reset_all();
        self.pending_markers.lock().clear();
        *self.conn_state.write() = ConnState::Disconnected;
        self.emit_log(
            if emergency { LogLevel::Alert } else { LogLevel::Info },
            LogCategory::Failover,
            0,
            "net-daemon",
            "-",
            if emergency {
                "Emergency FlushRoutes executed"
            } else {
                "Data plane disconnected cleanly"
            },
            None,
        );
    }

    /// Synchronous emergency teardown safe to invoke from Win32 SEH / console Ctrl-C handlers.
    pub fn emergency_sync_teardown(&self) {
        if let Some(guard) = self.emergency_route_guard.lock().take() {
            let _ = guard.lock().emergency_teardown();
        }
        self.egress_health.reset_all();
        self.pending_markers.lock().clear();
        *self.conn_state.write() = ConnState::Disconnected;
    }

    /// Handles a single `shared_proto::message::Request`.
    pub async fn handle_request(self: &Arc<Self>, req: Request) -> Response {
        match req {
            Request::Ping { nonce } => Response::Pong { nonce },
            Request::Connect => match self.connect_data_plane().await {
                Ok(()) => Response::Ok,
                Err(message) => Response::Error { code: 500, message },
            },
            Request::Disconnect => {
                self.disconnect_data_plane(false).await;
                Response::Ok
            }
            Request::FlushRoutes => {
                self.disconnect_data_plane(true).await;
                Response::Ok
            }
            Request::GetPolicy => Response::Policy(Box::new(self.policy())),
            Request::SetPolicy(new_pol) => {
                let mut pol = *new_pol;
                {
                    let mut guard = self.policy.write();
                    pol.revision = guard.revision.max(pol.revision).saturating_add(1);
                    *guard = pol.clone();
                }
                for n in &pol.nics {
                    self.shaper.set_nic_shaping(n.id, n.shaping);
                }
                if let Err(err) = self.policy_store.save(&pol) {
                    tracing::warn!(error = %err, "failed to persist policy.json");
                }
                let _ = self
                    .events_tx
                    .send(Event::AdaptersChanged(self.current_adapter_infos()));
                Response::Ok
            }
            Request::SetProcessControl {
                exe,
                steer,
                upstream,
                rx_cap_kbps,
                tx_cap_kbps,
            } => {
                let exe_lc = exe.to_ascii_lowercase();
                self.proc_controls.insert(
                    exe_lc.clone(),
                    ProcessControlOverride {
                        steer: Some(steer),
                        upstream,
                        rx_cap_kbps,
                        tx_cap_kbps,
                    },
                );
                for entry in &self.proc_runtime {
                    if entry.value().name.eq_ignore_ascii_case(&exe) {
                        self.shaper
                            .set_pid_limits_kbps(entry.value().pid, rx_cap_kbps, tx_cap_kbps);
                    }
                }
                {
                    let mut guard = self.policy.write();
                    if let Some(existing) = guard
                        .rules
                        .iter_mut()
                        .find(|r| r.kind == MatchKind::ExeName && r.pattern.eq_ignore_ascii_case(&exe))
                    {
                        existing.action = steer;
                        existing.enabled = true;
                    } else {
                        let next_id = guard.rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
                        guard.rules.push(ProcessRule {
                            id: next_id,
                            kind: MatchKind::ExeName,
                            pattern: exe,
                            action: steer,
                            enabled: true,
                        });
                    }
                    guard.revision = guard.revision.saturating_add(1);
                    let _ = self.policy_store.save(&guard);
                }
                Response::Ok
            }
            Request::ResetStats { nic } => {
                self.shaper.reset_nic(nic);
                Response::Ok
            }
            Request::ListAdapters => Response::Adapters(self.current_adapter_infos()),
            Request::DiscoverHostAdapters => match discover_host_adapters() {
                Ok(list) => Response::HostAdapters(list),
                Err(e) => Response::Error {
                    code: 501,
                    message: e.to_string(),
                },
            },
            Request::AddNicSource(cfg) => {
                let pol_copy = {
                    let mut guard = self.policy.write();
                    if let Some(existing) = guard.nics.iter_mut().find(|n| n.id == cfg.id) {
                        *existing = cfg.clone();
                    } else {
                        guard.nics.push(cfg.clone());
                    }
                    guard.revision = guard.revision.saturating_add(1);
                    guard.clone()
                };
                self.shaper.set_nic_shaping(cfg.id, cfg.shaping);
                let _ = self.policy_store.save(&pol_copy);
                let _ = self
                    .events_tx
                    .send(Event::AdaptersChanged(self.current_adapter_infos()));
                Response::Ok
            }
            Request::RemoveNicSource { id } => {
                let pol_copy = {
                    let mut guard = self.policy.write();
                    guard.nics.retain(|n| n.id != id);
                    guard.revision = guard.revision.saturating_add(1);
                    guard.clone()
                };
                let _ = self.policy_store.save(&pol_copy);
                let _ = self
                    .events_tx
                    .send(Event::AdaptersChanged(self.current_adapter_infos()));
                Response::Ok
            }
            Request::RenameNicSource { id, custom_alias } => {
                let pol_copy = {
                    let mut guard = self.policy.write();
                    if let Some(n) = guard.nics.iter_mut().find(|n| n.id == id) {
                        n.custom_alias = custom_alias;
                    }
                    guard.revision = guard.revision.saturating_add(1);
                    guard.clone()
                };
                let _ = self.policy_store.save(&pol_copy);
                let _ = self
                    .events_tx
                    .send(Event::AdaptersChanged(self.current_adapter_infos()));
                Response::Ok
            }
            Request::RunProbe { nic, kind } => {
                let pol = self.policy();
                let wan_target = pol
                    .nics
                    .iter()
                    .find(|n| n.id == nic)
                    .map(|n| n.probe_wan_target.clone())
                    .unwrap_or_else(|| "1.1.1.1".to_owned());
                let binding = self
                    .resolve_nic_binding_map()
                    .get(&nic)
                    .map(|(b, _, _)| *b);
                let result: ProbeResult =
                    DualHopProber::run_diagnostics(nic, kind, binding, &wan_target).await;
                Response::Probe(result)
            }
            Request::SetTelemetryInterval { interval_ms } => {
                let clamped = interval_ms.clamp(50, 5_000);
                self.telemetry_interval_ms.store(clamped, Ordering::Relaxed);
                Response::Ok
            }
            Request::Subscribe => {
                let _ = self
                    .events_tx
                    .send(Event::Telemetry(self.build_telemetry_tick()));
                let _ = self
                    .events_tx
                    .send(Event::Processes(self.build_process_rows()));
                Response::Ok
            }
            Request::DumpFlightRecorder => {
                let jsonl = self.flight_recorder.to_jsonl_string();
                let count = jsonl.lines().count();
                Response::FlightRecorder { count, jsonl }
            }
        }
    }

    /// Exports all Flight Recorder entries to `path` (helper for diagnostic dumps).
    pub fn dump_flight_recorder(&self, path: &Path) -> Result<usize, String> {
        self.flight_recorder
            .export_jsonl(path)
            .map_err(|e| e.to_string())
    }
}

/// Runs the Named Pipe IPC server (`\\.\pipe\NetControlCenter_IPC_v1`) and periodic telemetry broadcaster.
pub async fn serve(state: Arc<DaemonState>, shutdown: Arc<AtomicBool>) -> Result<(), IpcError> {
    let mut sec = PipeSecurityAttributes::from_sddl(IPC_PIPE_SDDL)?;

    // Periodic telemetry & process-table publisher.
    let tick_state = Arc::clone(&state);
    let tick_shutdown = Arc::clone(&shutdown);
    let telemetry_task = tokio::spawn(async move {
        let mut last_sample = Instant::now();
        while !tick_shutdown.load(Ordering::Acquire) {
            let interval_ms = tick_state.telemetry_interval_ms().max(50);
            tokio::time::sleep(Duration::from_millis(interval_ms as u64)).await;
            let elapsed = last_sample.elapsed();
            last_sample = Instant::now();
            tick_state.shaper.sample_rates(elapsed);
            let _ = tick_state
                .events_tx
                .send(Event::Telemetry(tick_state.build_telemetry_tick()));
            let _ = tick_state
                .events_tx
                .send(Event::Processes(tick_state.build_process_rows()));
        }
    });

    let mut first = true;
    while !shutdown.load(Ordering::Acquire) {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first);
        first = false;

        // SAFETY: `sec.as_raw_ptr()` points to a valid `SECURITY_ATTRIBUTES` with an SDDL descriptor.
        let pipe = unsafe { opts.create_with_security_attributes_raw(PIPE_NAME, sec.as_raw_ptr()) }?;

        tokio::select! {
            conn_res = pipe.connect() => {
                if let Err(err) = conn_res {
                    tracing::warn!(error = %err, "named pipe accept failed");
                    continue;
                }
                let client_state = Arc::clone(&state);
                tokio::spawn(async move {
                    handle_client(pipe, client_state).await;
                });
            }
            _ = async {
                while !shutdown.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            } => break,
        }
    }

    telemetry_task.abort();
    state.disconnect_data_plane(false).await;
    Ok(())
}

async fn handle_client(pipe: tokio::net::windows::named_pipe::NamedPipeServer, state: Arc<DaemonState>) {
    let (mut rd, mut wr) = tokio::io::split(pipe);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let mut events_rx = state.subscribe_events();
    let subscribed = Arc::new(AtomicBool::new(false));
    let sub_flag = Arc::clone(&subscribed);

    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(frame) = out_rx.recv() => {
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
                ev = events_rx.recv() => {
                    if !sub_flag.load(Ordering::Acquire) {
                        continue;
                    }
                    if let Ok(event) = ev {
                        if let Ok(frame) = encode_frame(FrameFlags(FrameFlags::EVENT), &event) {
                            if wr.write_all(&frame).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    let mut dec = FrameDecoder::new();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match rd.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                dec.feed(&buf[..n]);
                loop {
                    match dec.try_next::<Request>() {
                        Ok(Some((req, _flags))) => {
                            if matches!(req, Request::Subscribe) {
                                subscribed.store(true, Ordering::Release);
                            }
                            let resp = state.handle_request(req).await;
                            let flags = if matches!(resp, Response::Error { .. }) {
                                FrameFlags(FrameFlags::RESPONSE | FrameFlags::ERROR)
                            } else {
                                FrameFlags(FrameFlags::RESPONSE)
                            };
                            if let Ok(frame) = encode_frame(flags, &resp) {
                                if out_tx.send(frame).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            if let Ok(frame) = encode_frame(
                                FrameFlags(FrameFlags::RESPONSE | FrameFlags::ERROR),
                                &Response::Error {
                                    code: 400,
                                    message: err.to_string(),
                                },
                            ) {
                                let _ = out_tx.send(frame).await;
                            }
                            writer_task.abort();
                            return;
                        }
                    }
                }
            }
        }
    }

    writer_task.abort();
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_proto::codec::decode_frame;
    use shared_proto::policy::{NicConfig, NicRole, NicShaping};

    #[test]
    fn builds_pipe_sddl_security_descriptor_without_leaks() {
        let mut sec = match PipeSecurityAttributes::from_sddl(IPC_PIPE_SDDL) {
            Ok(s) => s,
            Err(e) => panic!("PipeSecurityAttributes::from_sddl failed: {e}"),
        };
        assert!(!sec.as_raw_ptr().is_null());
    }

    #[tokio::test]
    async fn daemon_state_handles_ipc_requests_in_memory() {
        let tmp_policy = std::env::temp_dir().join(format!(
            "ncc-ipc-policy-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_policy);
        let state = DaemonState::new_with_hosts(
            PathBuf::from("."),
            PathBuf::from("net-daemon.exe"),
            PolicyStore::new(tmp_policy.clone()),
            &[],
        );

        assert_eq!(
            state.handle_request(Request::Ping { nonce: 77 }).await,
            Response::Pong { nonce: 77 }
        );
        assert_eq!(
            state
                .handle_request(Request::SetTelemetryInterval { interval_ms: 100 })
                .await,
            Response::Ok
        );
        assert_eq!(state.telemetry_interval_ms(), 100);

        let nic = NicConfig {
            id: NicId(10),
            name: "Fiber".to_owned(),
            custom_alias: "Primary Fiber".to_owned(),
            adapter_guid: "{GUID-10}".to_owned(),
            probe_wan_target: "1.1.1.1".to_owned(),
            kill_switch_strict: false,
            priority_rank: 1,
            lb_weight: 75,
            is_metered: false,
            enabled: true,
            class: LinkClass::Unmetered,
            role: NicRole::Primary,
            spillover_kbps: 0,
            shaping: NicShaping::default(),
        };
        assert_eq!(
            state.handle_request(Request::AddNicSource(nic)).await,
            Response::Ok
        );
        assert_eq!(
            state
                .handle_request(Request::RenameNicSource {
                    id: NicId(10),
                    custom_alias: "Home Gigabit".to_owned()
                })
                .await,
            Response::Ok
        );
        let Response::Policy(pol) = state.handle_request(Request::GetPolicy).await else {
            panic!("expected Response::Policy");
        };
        assert_eq!(pol.nics.len(), 1);
        assert_eq!(pol.nics[0].custom_alias, "Home Gigabit");

        assert_eq!(
            state
                .handle_request(Request::RemoveNicSource { id: NicId(10) })
                .await,
            Response::Ok
        );
        assert!(state.policy().nics.is_empty());

        state.emit_log(
            LogLevel::Info,
            LogCategory::Steer,
            4242,
            "curl.exe",
            "1.1.1.1:443",
            "TCP steer -> Wi-Fi",
            Some(NicId(14)),
        );
        let Response::FlightRecorder { count, jsonl } =
            state.handle_request(Request::DumpFlightRecorder).await
        else {
            panic!("expected Response::FlightRecorder");
        };
        assert_eq!(count, 1);
        assert!(jsonl.contains("curl.exe"));
        assert!(jsonl.contains("STEER"));

        let _ = std::fs::remove_file(&tmp_policy);
    }

    #[test]
    fn reconciles_stale_shims_and_auto_seeds_gateway_nics_sequentially() {
        let hosts = vec![
            HostAdapterInfo {
                if_index: 20,
                adapter_guid: "{VBOX}".into(),
                windows_friendly_name: "Ethernet 2".into(),
                hardware_description: "VirtualBox Host-Only Ethernet Adapter".into(),
                mac_address: "0A:00:27:00:00:14".into(),
                ipv4_addr: Some([192, 168, 56, 1]),
                gateway_ipv4: None,
                link_speed_mbps: 1000,
                is_up: true,
                kind_label: "Ethernet".into(),
                is_virtual: true,
            },
            HostAdapterInfo {
                if_index: 14,
                adapter_guid: "{WIFI}".into(),
                windows_friendly_name: "Wi-Fi".into(),
                hardware_description: "Intel Wi-Fi 6E".into(),
                mac_address: "02:00:00:00:00:01".into(),
                ipv4_addr: Some([192, 168, 10, 50]),
                gateway_ipv4: Some([192, 168, 10, 1]),
                link_speed_mbps: 86,
                is_up: true,
                kind_label: "Wi-Fi".into(),
                is_virtual: false,
            },
            HostAdapterInfo {
                if_index: 12,
                adapter_guid: "{USB}".into(),
                windows_friendly_name: "Ethernet 3".into(),
                hardware_description: "Remote NDIS Tether".into(),
                mac_address: "02:1A:11:FA:31:C4".into(),
                ipv4_addr: Some([192, 168, 42, 10]),
                gateway_ipv4: Some([192, 168, 42, 1]),
                link_speed_mbps: 425,
                is_up: true,
                kind_label: "USB Tethering".into(),
                is_virtual: false,
            },
        ];

        let mut pol = PolicySet {
            nics: vec![NicConfig {
                id: NicId(45),
                name: "Wi-Fi-QoS Packet Scheduler-0000".into(),
                custom_alias: String::new(),
                adapter_guid: "{SHIM-0000}".into(),
                probe_wan_target: "1.1.1.1".into(),
                kill_switch_strict: false,
                priority_rank: 1,
                lb_weight: 50,
                is_metered: false,
                enabled: true,
                class: LinkClass::Unmetered,
                role: NicRole::Primary,
                spillover_kbps: 0,
                shaping: NicShaping::default(),
            }],
            ..PolicySet::default()
        };

        assert!(reconcile_policy_with_host_adapters(&mut pol, &hosts));
        assert_eq!(pol.nics.len(), 2);
        assert_eq!(pol.nics[0].id, NicId(14));
        assert_eq!(pol.nics[0].priority_rank, 1);
        assert!(!pol.nics[0].is_metered);
        assert_eq!(pol.nics[1].id, NicId(12));
        assert_eq!(pol.nics[1].priority_rank, 2);
        assert!(pol.nics[1].is_metered);
    }

    #[test]
    fn host_to_adapter_info_propagates_wifi_ssid() {
        let wifi_host = HostAdapterInfo {
            if_index: 14,
            adapter_guid: "{WIFI-GUID}".into(),
            windows_friendly_name: "Wi-Fi".into(),
            hardware_description: "Intel(R) Wi-Fi 6E AX211".into(),
            mac_address: "02:00:00:00:00:01".into(),
            ipv4_addr: Some([192, 168, 10, 50]),
            gateway_ipv4: Some([192, 168, 10, 1]),
            link_speed_mbps: 86,
            is_up: true,
            kind_label: "Wi-Fi · OfficeNet".into(),
            is_virtual: false,
        };
        let wifi_info = host_to_adapter_info(&wifi_host, None);
        assert_eq!(wifi_info.media, MediaKind::Wifi);
        assert_eq!(
            wifi_info.wifi.as_ref().map(|w| w.ssid.as_str()),
            Some("Wi-Fi · OfficeNet")
        );

        let eth_host = HostAdapterInfo {
            if_index: 10,
            adapter_guid: "{ETH-GUID}".into(),
            windows_friendly_name: "Ethernet".into(),
            hardware_description: "Realtek PCIe".into(),
            mac_address: "00:11:22:33:44:55".into(),
            ipv4_addr: Some([192, 168, 1, 20]),
            gateway_ipv4: Some([192, 168, 1, 1]),
            link_speed_mbps: 1000,
            is_up: true,
            kind_label: "Ethernet".into(),
            is_virtual: false,
        };
        let eth_info = host_to_adapter_info(&eth_host, None);
        assert_eq!(eth_info.media, MediaKind::Ethernet);
        assert!(eth_info.wifi.is_none());
    }

    #[tokio::test]
    async fn non_blocking_pkt_task_and_channel_teardown_completes_under_500ms() {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let (egress_tx, egress_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
        // Keep an extra sender clone alive deliberately to prove `recv_timeout(50ms)` still exits promptly.
        let _lingering_clone = egress_tx.clone();

        let worker = std::thread::Builder::new()
            .name("test-wintun-egress".to_owned())
            .spawn(move || {
                while !thread_stop.load(Ordering::Acquire) {
                    match egress_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .unwrap_or_else(|e| panic!("spawn failed: {e}"));

        let (_in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(64);
        let task_stop = Arc::clone(&stop);
        let pkt_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(2));
            while !task_stop.load(Ordering::Acquire) {
                tokio::select! {
                    _ = in_rx.recv() => {}
                    _ = interval.tick() => {}
                }
            }
        });

        let nat = Arc::new(UdpNatTable::default());
        nat.upsert_session(
            SocketKey {
                proto: Proto::Udp,
                src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 250, 2)),
                src_port: 55000,
                dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                dst_port: 53,
            },
            1234,
            NicId(14),
            Steer::Auto,
            Instant::now(),
        );

        let t0 = Instant::now();
        stop.store(true, Ordering::Release);
        drop(egress_tx);
        nat.clear();
        pkt_task.abort();
        let _ = tokio::time::timeout(Duration::from_secs(2), pkt_task).await;
        let joined = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || worker.join()),
        )
        .await;

        let elapsed = t0.elapsed();
        assert!(joined.is_ok());
        assert_eq!(nat.total_sessions(), 0);
        assert!(
            elapsed < Duration::from_millis(500),
            "teardown took {elapsed:?}, expected < 500ms"
        );
    }

    #[test]
    fn frame_decode_roundtrip_check() {
        let encoded = match encode_frame(FrameFlags::default(), &Request::DiscoverHostAdapters) {
            Ok(b) => b,
            Err(e) => panic!("encode failed: {e}"),
        };
        let decoded = decode_frame::<Request>(&encoded);
        assert!(matches!(decoded, Ok((Request::DiscoverHostAdapters, _, _))));
    }

    #[tokio::test]
    async fn telemetry_and_process_rows_report_rx_and_tx_independently() {
        let tmp_policy = std::env::temp_dir().join(format!(
            "ncc-telemetry-rxtx-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_policy);
        let state = DaemonState::new_with_hosts(
            PathBuf::from("."),
            PathBuf::from("net-daemon.exe"),
            PolicyStore::new(tmp_policy.clone()),
            &[],
        );

        let wifi = NicId(14);
        let usb = NicId(12);
        let mut pol = state.policy();
        pol.nics = vec![
            NicConfig {
                id: wifi,
                name: "Wi-Fi".to_owned(),
                custom_alias: String::new(),
                adapter_guid: "{WIFI-GUID}".to_owned(),
                probe_wan_target: "1.1.1.1".to_owned(),
                kill_switch_strict: false,
                priority_rank: 1,
                lb_weight: 50,
                is_metered: false,
                enabled: true,
                class: LinkClass::Unmetered,
                role: NicRole::Primary,
                spillover_kbps: 0,
                shaping: NicShaping::default(),
            },
            NicConfig {
                id: usb,
                name: "Ethernet 3".to_owned(),
                custom_alias: String::new(),
                adapter_guid: "{USB-GUID}".to_owned(),
                probe_wan_target: "1.1.1.1".to_owned(),
                kill_switch_strict: false,
                priority_rank: 2,
                lb_weight: 50,
                is_metered: true,
                enabled: true,
                class: LinkClass::Metered,
                role: NicRole::Backup,
                spillover_kbps: 0,
                shaping: NicShaping::default(),
            },
        ];
        assert_eq!(state.handle_request(Request::SetPolicy(Box::new(pol))).await, Response::Ok);

        let pid = 4242u32;
        state.proc_runtime.insert(
            pid,
            ProcessRuntime {
                pid,
                name: "firefox.exe".to_owned(),
                exe_path: "C:\\Program Files\\Mozilla Firefox\\firefox.exe".to_owned(),
                active_nic: Some(wifi),
                connections: 1,
                unmetered_bytes: 0,
                metered_bytes: 0,
            },
        );

        // Simulate 12 Mbps RX (375,000 B in 250 ms = 1,500,000 B/s) + 50 KB/s TX (12,500 B in 250 ms).
        assert!(state.shaper.admit_rx(wifi, Some(pid), 375_000));
        state.record_proc_bytes(pid, wifi, 375_000);
        assert!(state.shaper.admit_tx(wifi, Some(pid), 12_500));
        state.record_proc_bytes(pid, wifi, 12_500);
        // Credit metered failover traffic separately on USB.
        assert!(state.shaper.admit_rx(usb, Some(pid), 1_024));
        state.record_proc_bytes(pid, usb, 1_024);

        state.shaper.sample_rates(Duration::from_millis(250));

        let tick = state.build_telemetry_tick();
        let Some(wifi_sample) = tick.nics.iter().find(|n| n.nic == wifi) else {
            panic!("missing Wi-Fi sample");
        };
        assert_eq!(wifi_sample.rx_total, 375_000);
        assert_eq!(wifi_sample.tx_total, 12_500);
        assert_eq!(wifi_sample.rx_bps, 1_500_000);
        assert_eq!(wifi_sample.tx_bps, 50_000);

        let Some(usb_sample) = tick.nics.iter().find(|n| n.nic == usb) else {
            panic!("missing USB sample");
        };
        assert_eq!(usb_sample.rx_total, 1_024);
        assert_eq!(usb_sample.tx_total, 0);
        assert_eq!(usb_sample.rx_bps, 4_096);
        assert_eq!(usb_sample.tx_bps, 0);

        let rows = state.build_process_rows();
        let Some(row) = rows.iter().find(|r| r.pid == pid) else {
            panic!("missing firefox.exe row");
        };
        assert_eq!(row.rx_bps, 1_504_096);
        assert_eq!(row.tx_bps, 50_000);
        assert_eq!(row.unmetered_bytes, 387_500);
        assert_eq!(row.metered_bytes, 1_024);

        let _ = std::fs::remove_file(&tmp_policy);
    }
}
