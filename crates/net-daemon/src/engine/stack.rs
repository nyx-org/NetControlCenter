//! Userspace `smoltcp` TCP Proxy (`>= 512 KB` BDP ring buffers) & Stateful UDP NAT (`512/PID` LRU + 5s reaper).

use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use shared_proto::policy::{NicId, Steer as RoutePolicy};
use shared_proto::telemetry::{LogCategory, LogLevel, RouteLogEntry};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};

use crate::egress::binder::{bind_tcp_socket, bind_udp_socket, BinderError, NicBinding};
use crate::engine::htb_shaper::HtbShaper;
use crate::inspector::pid_resolver::{Proto, SocketKey};
use crate::safety::persistence::FlightRecorder;

/// Optional per-packet callback reporting admitted RX bytes for a `(pid, nic, bytes)` tuple.
pub type RxBytesHook = Arc<dyn Fn(u32, NicId, u64) + Send + Sync>;

/// Maximum TCP RX slice admitted per `HtbShaper::admit_rx` call (`<= MIN_BURST_BYTES = 1500`),
/// guaranteeing even small RX caps (`>= 1 KB/s`) make forward progress without deadlocking.
const TCP_RX_ADMIT_SLICE: usize = 1500;

/// Minimum `smoltcp` per-direction socket ring buffer (512 KiB) to sustain high-BDP links without throttling.
pub const TCP_RING_BUFFER_BYTES: usize = 512 * 1024;

/// Maximum concurrent UDP NAT sessions per PID before LRU eviction triggers.
pub const MAX_UDP_SESSIONS_PER_PID: usize = 512;

/// UDP NAT idle TTL for DNS (destination port 53).
pub const UDP_DNS_TTL: Duration = Duration::from_secs(30);

/// UDP NAT idle TTL for general non-DNS traffic.
pub const UDP_GENERAL_TTL: Duration = Duration::from_secs(120);

/// Interval for the background UDP NAT TTL reaper task.
pub const UDP_REAPER_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum concurrent TCP flows tracked in `smoltcp` (oldest idle evicted if exceeded).
pub const MAX_TCP_FLOWS: usize = 512;

/// Connect timeout for outbound NIC-bound TCP relays.
pub const TCP_EGRESS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum time a listening `smoltcp` socket may sit idle before completing handshake.
pub const TCP_LISTEN_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum idle time for half-closed / closing `smoltcp` sockets.
pub const TCP_HALF_CLOSED_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum idle time for established `smoltcp` sockets with no data activity.
pub const TCP_ESTABLISHED_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Consecutive egress failures on a NIC before flagging a silent data-plane stall.
pub const DATA_PLANE_STALL_THRESHOLD: u32 = 5;

/// Returns `true` when an egress bind/connect I/O error indicates a stalled or unreachable local NIC path
/// (`ConnectionRefused` returns `false` because receiving a remote TCP RST proves the NIC path is live).
pub fn is_nic_stall_io_error(kind: ErrorKind) -> bool {
    kind != ErrorKind::ConnectionRefused
}

/// Returns `true` when a connect I/O error indicates the bound local NIC/path is immediately dead
/// (`WSAEADDRNOTAVAIL`=10049, `WSAENETDOWN`=10050, `WSAENETUNREACH`=10051, `WSAEHOSTDOWN`=10064,
/// `WSAEHOSTUNREACH`=10065). Never returns `true` for `ConnectionRefused` (remote TCP RST).
pub fn is_immediate_nic_dead_io_error(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::AddrNotAvailable {
        return true;
    }
    matches!(err.raw_os_error(), Some(10049 | 10050 | 10051 | 10064 | 10065))
}

enum EgressConnectFailure {
    Bind(BinderError),
    ConnectIo(std::io::Error),
    TimedOut,
}

async fn try_connect_tcp_bound(
    binding: NicBinding,
    remote: SocketAddr,
) -> Result<tokio::net::TcpStream, EgressConnectFailure> {
    let bound_sock = bind_tcp_socket(&binding).map_err(EgressConnectFailure::Bind)?;
    match tokio::time::timeout(TCP_EGRESS_CONNECT_TIMEOUT, bound_sock.connect(remote)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(err)) => Err(EgressConnectFailure::ConnectIo(err)),
        Err(_) => Err(EgressConnectFailure::TimedOut),
    }
}

fn record_fr_event(
    fr: Option<&Arc<FlightRecorder>>,
    level: LogLevel,
    pid: u32,
    nic: NicId,
    remote: String,
    decision: String,
) {
    let Some(rec) = fr else {
        return;
    };
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    rec.record(RouteLogEntry {
        unix_ms,
        level,
        category: LogCategory::Steer,
        pid,
        process: format!("pid:{pid}"),
        remote,
        decision,
        nic: Some(nic),
    });
}

#[derive(Debug, Error)]
pub enum StackError {
    #[error("packet is not a supported non-fragmented IPv4 TCP/UDP packet")]
    UnsupportedPacket,
    #[error("egress socket bind failed: {0}")]
    Binder(#[from] BinderError),
    #[error("smoltcp listen failed: {0}")]
    Listen(String),
    #[error("UDP NAT forwarding I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Parses a non-fragmented IPv4 TCP/UDP packet into `(SocketKey, transport_header_offset)`.
pub fn parse_ipv4_5tuple(packet: &[u8]) -> Option<(SocketKey, usize)> {
    if packet.len() < 20 {
        return None;
    }
    if (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl || packet.len() < total_len {
        return None;
    }
    // Skip fragmented packets (`MF` bit or non-zero fragment offset).
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    if (flags_frag & 0x3FFF) != 0 {
        return None;
    }

    let proto = match packet[9] {
        6 => Proto::Tcp,
        17 => Proto::Udp,
        _ => return None,
    };
    let min_l4 = match proto {
        Proto::Tcp => 20,
        Proto::Udp => 8,
    };
    if total_len < ihl + min_l4 {
        return None;
    }

    let src_ip = IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);

    Some((
        SocketKey {
            proto,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        ihl,
    ))
}

/// Parses an IPv4 UDP packet and returns `(SocketKey, udp_payload_slice)`.
pub fn parse_ipv4_udp_datagram(packet: &[u8]) -> Option<(SocketKey, &[u8])> {
    let (key, ihl) = parse_ipv4_5tuple(packet)?;
    if key.proto != Proto::Udp {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let udp_len = u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) as usize;
    if udp_len < 8 || ihl + udp_len > total_len {
        return None;
    }
    Some((key, &packet[ihl + 8..ihl + udp_len]))
}

/// Returns `true` for non-routable local/noise destination IPs (multicast, broadcast,
/// link-local `169.254.0.0/16` / `fe80::/10`, loopback, and unspecified) that should never
/// enter UDP NAT or split-tunnel steering.
pub fn is_non_routable_noise_dest(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
                || v4.is_loopback()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_multicast()
                || v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Validates both IPv4 header checksum and UDP checksum (RFC 768) for a constructed Wintun packet.
pub fn verify_ipv4_udp_checksums(packet: &[u8]) -> bool {
    if packet.len() < 28 || (packet[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 8 {
        return false;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl + 8 || packet.len() < total_len {
        return false;
    }
    if packet[9] != 17 {
        return false;
    }
    let udp_len = u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) as usize;
    if udp_len < 8 || ihl + udp_len > total_len {
        return false;
    }
    if internet_checksum(0, &packet[..ihl]) != 0 {
        return false;
    }
    let udp_csum = u16::from_be_bytes([packet[ihl + 6], packet[ihl + 7]]);
    if udp_csum == 0 {
        return true;
    }
    let mut pseudo_sum: u32 = 0;
    for chunk in packet[12..16]
        .chunks_exact(2)
        .chain(packet[16..20].chunks_exact(2))
    {
        pseudo_sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    pseudo_sum += 17u32;
    pseudo_sum += udp_len as u32;
    internet_checksum(pseudo_sum, &packet[ihl..ihl + udp_len]) == 0
}

fn internet_checksum(mut sum: u32, data: &[u8]) -> u16 {
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a valid IPv4 + UDP packet (with IPv4 header and UDP pseudo-header checksums) for Wintun injection.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(8usize.checked_add(payload.len())?).ok()?;
    let total_len = u16::try_from(20usize.checked_add(udp_len as usize)?).ok()?;
    let mut pkt = Vec::with_capacity(total_len as usize);

    // IPv4 header (20 bytes)
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Identification
    pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // Don't fragment
    pkt.push(64); // TTL
    pkt.push(17); // UDP
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Header checksum placeholder
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());

    let ip_csum = internet_checksum(0, &pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header (8 bytes) + payload
    let udp_start = pkt.len();
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum placeholder
    pkt.extend_from_slice(payload);

    let mut pseudo_sum: u32 = 0;
    for chunk in src_ip
        .octets()
        .chunks_exact(2)
        .chain(dst_ip.octets().chunks_exact(2))
    {
        pseudo_sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    pseudo_sum += 17u32;
    pseudo_sum += udp_len as u32;

    let udp_csum = internet_checksum(pseudo_sum, &pkt[udp_start..]);
    let final_udp_csum = if udp_csum == 0 { 0xFFFF } else { udp_csum };
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&final_udp_csum.to_be_bytes());
    Some(pkt)
}

/// Virtual `Medium::Ip` packet device feeding `smoltcp::iface::Interface`.
pub struct TunDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl TunDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }

    pub fn push_rx(&mut self, packet: Vec<u8>) {
        self.rx_queue.push_back(packet);
    }

    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }

    pub fn tx_len(&self) -> usize {
        self.tx_queue.len()
    }
}

pub struct TunRxToken(Vec<u8>);

impl RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct TunTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for TunTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for TunDevice {
    type RxToken<'a>
        = TunRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TunTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((TunRxToken(pkt), TunTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Returns `true` for initial IPv4 TCP `SYN` packets (`SYN` set and `ACK` cleared).
pub fn is_ipv4_tcp_syn(packet: &[u8]) -> bool {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet[9] != 6 || packet.len() < ihl + 20 {
        return false;
    }
    let flags = packet[ihl + 13];
    (flags & 0x02) != 0 && (flags & 0x10) == 0
}

/// Lock-free tracker for consecutive outbound TCP/UDP egress bind/connect/send failures per NIC.
#[derive(Debug, Default)]
pub struct EgressHealthTracker {
    consecutive_failures: DashMap<NicId, u32>,
}

impl EgressHealthTracker {
    pub fn new() -> Self {
        Self {
            consecutive_failures: DashMap::new(),
        }
    }

    pub fn record_success(&self, nic: NicId) {
        self.consecutive_failures.insert(nic, 0);
    }

    pub fn record_failure(&self, nic: NicId) -> u32 {
        let mut entry = self.consecutive_failures.entry(nic).or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    pub fn take_stalled_nics(&self, threshold: u32) -> Vec<NicId> {
        let t = threshold.max(1);
        let mut stalled = Vec::new();
        for mut entry in self.consecutive_failures.iter_mut() {
            if *entry.value() >= t {
                stalled.push(*entry.key());
                *entry.value_mut() = 0;
            }
        }
        stalled
    }

    pub fn reset_all(&self) {
        self.consecutive_failures.clear();
    }
}

struct TcpFlowState {
    key: SocketKey,
    pid: u32,
    active_nic: Arc<AtomicU64>,
    policy: RoutePolicy,
    created_at: Instant,
    last_active: Instant,
    egress_abort: Arc<AtomicBool>,
    pending_to_egress: Option<Vec<u8>>,
    to_egress_tx: Option<mpsc::Sender<Vec<u8>>>,
    pending_from_egress: Option<(Vec<u8>, usize)>,
    from_egress_rx: Option<mpsc::Receiver<Vec<u8>>>,
    egress_task: Option<tokio::task::JoinHandle<()>>,
}

impl TcpFlowState {
    fn nic(&self) -> NicId {
        NicId(self.active_nic.load(Ordering::Acquire))
    }
}

impl Drop for TcpFlowState {
    fn drop(&mut self) {
        if let Some(task) = self.egress_task.take() {
            task.abort();
        }
    }
}

/// Userspace `smoltcp` TCP terminator + failover `TCP RST` flusher.
pub struct TcpStackEngine {
    device: TunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: HashMap<SocketHandle, TcpFlowState>,
    flow_by_key: HashMap<SocketKey, SocketHandle>,
    egress_health: Arc<EgressHealthTracker>,
    flight_recorder: Option<Arc<FlightRecorder>>,
    shaper: Option<Arc<HtbShaper>>,
    rx_hook: Option<RxBytesHook>,
    egress_fail_notify: Option<Arc<Notify>>,
    start_instant: Instant,
}

impl TcpStackEngine {
    /// Creates an `any_ip` Layer-3 `smoltcp` interface ready to terminate intercepted Wintun TCP flows.
    pub fn new(mtu: usize) -> Self {
        Self::new_with_health(mtu, Arc::new(EgressHealthTracker::new()))
    }

    /// Creates a `TcpStackEngine` reporting outbound bind/connect failures to `egress_health`.
    pub fn new_with_health(mtu: usize, egress_health: Arc<EgressHealthTracker>) -> Self {
        let mut device = TunDevice::new(mtu);
        let cfg = Config::new(HardwareAddress::Ip);
        let now = SmolInstant::from_millis(0);
        let mut iface = Interface::new(cfg, &mut device, now);
        let tun_router_ip = Ipv4Address::new(100, 64, 250, 1);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(tun_router_ip), 30));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(tun_router_ip);
        iface.set_any_ip(true);

        Self {
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            flows: HashMap::new(),
            flow_by_key: HashMap::new(),
            egress_health,
            flight_recorder: None,
            shaper: None,
            rx_hook: None,
            egress_fail_notify: None,
            start_instant: Instant::now(),
        }
    }

    /// Attaches a `FlightRecorder` so TCP egress bind/connect/read failures are captured for diagnostics.
    pub fn with_flight_recorder(mut self, fr: Arc<FlightRecorder>) -> Self {
        self.flight_recorder = Some(fr);
        self
    }

    /// Attaches an `HtbShaper` to account and enforce RX limits on downloaded TCP bytes.
    pub fn with_shaper(mut self, shaper: Arc<HtbShaper>) -> Self {
        self.shaper = Some(shaper);
        self
    }

    /// Attaches a callback notified for every batch of admitted TCP RX bytes.
    pub fn with_rx_hook(mut self, hook: RxBytesHook) -> Self {
        self.rx_hook = Some(hook);
        self
    }

    /// Attaches a wakeup handle signaled immediately when an outbound TCP bind/connect fails on a dead local NIC.
    pub fn with_egress_fail_notify(mut self, notify: Arc<Notify>) -> Self {
        self.egress_fail_notify = Some(notify);
        self
    }

    fn smol_now(&self) -> SmolInstant {
        let ms = self.start_instant.elapsed().as_millis().min(i64::MAX as u128) as i64;
        SmolInstant::from_millis(ms)
    }

    pub fn active_flow_count(&self) -> usize {
        self.flows.len()
    }

    pub fn socket_buffer_capacities(&self, handle: SocketHandle) -> Option<(usize, usize)> {
        if !self.flows.contains_key(&handle) {
            return None;
        }
        let sock = self.sockets.get::<tcp::Socket<'_>>(handle);
        Some((sock.recv_capacity(), sock.send_capacity()))
    }

    pub fn socket_state(&self, handle: SocketHandle) -> TcpState {
        if !self.flows.contains_key(&handle) {
            return TcpState::Closed;
        }
        self.sockets.get::<tcp::Socket<'_>>(handle).state()
    }

    /// Feeds an incoming IPv4 packet from Wintun into `smoltcp`.
    pub fn push_ingress_packet(&mut self, packet: Vec<u8>) {
        self.device.push_rx(packet);
    }

    /// Drains the next outbound IP packet produced by `smoltcp` (SYN-ACK, data, FIN, or RST).
    pub fn pop_egress_packet(&mut self) -> Option<Vec<u8>> {
        self.device.pop_tx()
    }

    fn evict_oldest_flow_if_full(&mut self) {
        if self.flows.len() < MAX_TCP_FLOWS {
            return;
        }
        let Some((&oldest_handle, _)) = self.flows.iter().min_by_key(|(_, f)| f.last_active)
        else {
            return;
        };
        if let Some(removed) = self.flows.remove(&oldest_handle) {
            if self.flow_by_key.get(&removed.key) == Some(&oldest_handle) {
                self.flow_by_key.remove(&removed.key);
            }
        }
        self.sockets.get_mut::<tcp::Socket<'_>>(oldest_handle).abort();
        let _ = self.iface.poll(self.smol_now(), &mut self.device, &mut self.sockets);
        self.sockets.remove(oldest_handle);
    }

    /// Terminates a new Wintun TCP flow in `smoltcp` with `>= 512 KB` RX/TX ring buffers and optionally
    /// spawns a bounded-timeout async Tokio relay connected via `egress_binding`.
    pub fn open_tcp_flow(
        &mut self,
        key: SocketKey,
        pid: u32,
        nic: NicId,
        policy: RoutePolicy,
        egress_binding: Option<NicBinding>,
    ) -> Result<SocketHandle, StackError> {
        self.open_tcp_flow_with_fallback(key, pid, nic, policy, egress_binding, None)
    }

    /// Opens a Wintun TCP flow with an optional standby `(NicId, NicBinding)` used for transparent
    /// in-flow failover if the primary binding fails immediately with a local dead-NIC error.
    pub fn open_tcp_flow_with_fallback(
        &mut self,
        key: SocketKey,
        pid: u32,
        nic: NicId,
        policy: RoutePolicy,
        egress_binding: Option<NicBinding>,
        fallback_binding: Option<(NicId, NicBinding)>,
    ) -> Result<SocketHandle, StackError> {
        let now = Instant::now();
        if let Some(&existing) = self.flow_by_key.get(&key) {
            if let Some(flow) = self.flows.get_mut(&existing) {
                flow.last_active = now;
                return Ok(existing);
            }
            self.flow_by_key.remove(&key);
        }

        self.evict_oldest_flow_if_full();

        let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RING_BUFFER_BYTES]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RING_BUFFER_BYTES]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);

        let listen_ep = match key.dst_ip {
            IpAddr::V4(v4) => IpListenEndpoint::from(IpEndpoint::new(
                IpAddress::Ipv4(v4),
                key.dst_port,
            )),
            IpAddr::V6(v6) => IpListenEndpoint::from(IpEndpoint::new(
                IpAddress::Ipv6(v6),
                key.dst_port,
            )),
        };
        sock.listen(listen_ep)
            .map_err(|e| StackError::Listen(format!("{e:?}")))?;

        let handle = self.sockets.add(sock);
        let egress_abort = Arc::new(AtomicBool::new(false));
        let active_nic = Arc::new(AtomicU64::new(nic.0));

        let (to_egress_tx, from_egress_rx, egress_task) = if let Some(binding) = egress_binding {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let (to_tx, mut to_rx) = mpsc::channel::<Vec<u8>>(256);
                let (from_tx, from_rx) = mpsc::channel::<Vec<u8>>(256);
                let remote = SocketAddr::new(key.dst_ip, key.dst_port);
                let task_abort = Arc::clone(&egress_abort);
                let task_health = Arc::clone(&self.egress_health);
                let task_fr = self.flight_recorder.clone();
                let task_notify = self.egress_fail_notify.clone();
                let task_active_nic = Arc::clone(&active_nic);
                let handle_task = rt.spawn(async move {
                    let stream = match try_connect_tcp_bound(binding, remote).await {
                        Ok(s) => {
                            task_health.record_success(nic);
                            s
                        }
                        Err(primary_err) => {
                            let local_dead = match &primary_err {
                                EgressConnectFailure::Bind(err) => {
                                    task_health.record_failure(nic);
                                    tracing::warn!(error = %err, nic = nic.0, src = %binding.local_ip, "TCP egress bind failed");
                                    true
                                }
                                EgressConnectFailure::ConnectIo(err) => {
                                    if is_nic_stall_io_error(err.kind()) {
                                        task_health.record_failure(nic);
                                    } else {
                                        task_health.record_success(nic);
                                    }
                                    tracing::warn!(error = %err, nic = nic.0, src = %binding.local_ip, %remote, "TCP egress connect failed");
                                    is_immediate_nic_dead_io_error(err)
                                }
                                EgressConnectFailure::TimedOut => {
                                    task_health.record_failure(nic);
                                    if let Some(notify) = &task_notify {
                                        notify.notify_one();
                                    }
                                    tracing::warn!(nic = nic.0, src = %binding.local_ip, %remote, "TCP egress connect timed out");
                                    record_fr_event(
                                        task_fr.as_ref(),
                                        LogLevel::Warn,
                                        pid,
                                        nic,
                                        remote.to_string(),
                                        format!("TCP egress connect timed out (5s, src={})", binding.local_ip),
                                    );
                                    task_abort.store(true, Ordering::Release);
                                    return;
                                }
                            };

                            if local_dead {
                                if let Some(notify) = &task_notify {
                                    notify.notify_one();
                                }
                            }

                            if let (true, Some((fb_nic, fb_binding))) = (local_dead, fallback_binding) {
                                match try_connect_tcp_bound(fb_binding, remote).await {
                                    Ok(s) => {
                                        task_active_nic.store(fb_nic.0, Ordering::Release);
                                        task_health.record_success(fb_nic);
                                        record_fr_event(
                                            task_fr.as_ref(),
                                            LogLevel::Info,
                                            pid,
                                            fb_nic,
                                            remote.to_string(),
                                            format!(
                                                "TCP transparent failover NIC {} -> NIC {} ({})",
                                                nic.0, fb_nic.0, fb_binding.local_ip
                                            ),
                                        );
                                        s
                                    }
                                    Err(fb_err) => {
                                        let msg = match fb_err {
                                            EgressConnectFailure::Bind(err) => {
                                                task_health.record_failure(fb_nic);
                                                format!("TCP fallback bind failed (src={}): {err}", fb_binding.local_ip)
                                            }
                                            EgressConnectFailure::ConnectIo(err) => {
                                                if is_nic_stall_io_error(err.kind()) {
                                                    task_health.record_failure(fb_nic);
                                                } else {
                                                    task_health.record_success(fb_nic);
                                                }
                                                format!("TCP fallback connect failed (src={}): {err}", fb_binding.local_ip)
                                            }
                                            EgressConnectFailure::TimedOut => {
                                                task_health.record_failure(fb_nic);
                                                format!("TCP fallback connect timed out (src={})", fb_binding.local_ip)
                                            }
                                        };
                                        tracing::warn!(nic = fb_nic.0, %remote, "{msg}");
                                        record_fr_event(
                                            task_fr.as_ref(),
                                            LogLevel::Warn,
                                            pid,
                                            fb_nic,
                                            remote.to_string(),
                                            msg,
                                        );
                                        task_abort.store(true, Ordering::Release);
                                        return;
                                    }
                                }
                            } else {
                                let msg = match primary_err {
                                    EgressConnectFailure::Bind(err) => {
                                        format!("TCP egress bind failed (src={}): {err}", binding.local_ip)
                                    }
                                    EgressConnectFailure::ConnectIo(err) => {
                                        format!("TCP egress connect failed (src={}): {err}", binding.local_ip)
                                    }
                                    EgressConnectFailure::TimedOut => unreachable!(),
                                };
                                record_fr_event(
                                    task_fr.as_ref(),
                                    LogLevel::Warn,
                                    pid,
                                    nic,
                                    remote.to_string(),
                                    msg,
                                );
                                task_abort.store(true, Ordering::Release);
                                return;
                            }
                        }
                    };
                    let (mut reader, mut writer) = stream.into_split();
                    let write_task = tokio::spawn(async move {
                        while let Some(chunk) = to_rx.recv().await {
                            if writer.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        let _ = writer.shutdown().await;
                    });
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        match reader.read(&mut buf).await {
                            Ok(0) => break,
                            Err(err) => {
                                let cur_nic = NicId(task_active_nic.load(Ordering::Acquire));
                                tracing::warn!(error = %err, nic = cur_nic.0, %remote, "TCP egress read error");
                                record_fr_event(
                                    task_fr.as_ref(),
                                    LogLevel::Warn,
                                    pid,
                                    cur_nic,
                                    remote.to_string(),
                                    format!("TCP egress read error: {err}"),
                                );
                                task_abort.store(true, Ordering::Release);
                                break;
                            }
                            Ok(n) => {
                                if from_tx.send(buf[..n].to_vec()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    write_task.abort();
                });
                (Some(to_tx), Some(from_rx), Some(handle_task))
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };

        self.flow_by_key.insert(key, handle);
        self.flows.insert(
            handle,
            TcpFlowState {
                key,
                pid,
                active_nic,
                policy,
                created_at: now,
                last_active: now,
                egress_abort,
                pending_to_egress: None,
                to_egress_tx,
                pending_from_egress: None,
                from_egress_rx,
                egress_task,
            },
        );
        Ok(handle)
    }

    /// Returns `true` if `key` currently belongs to an active tracked TCP flow.
    pub fn has_active_flow(&self, key: &SocketKey) -> bool {
        self.flow_by_key.contains_key(key)
    }

    /// Returns `(pid, nic)` for an active tracked TCP flow without scanning OS process tables.
    pub fn active_flow_meta(&self, key: &SocketKey) -> Option<(u32, NicId)> {
        let &handle = self.flow_by_key.get(key)?;
        let flow = self.flows.get(&handle)?;
        Some((flow.pid, flow.nic()))
    }

    /// Fast-path ingress for non-SYN packets belonging to an already-tracked TCP flow.
    pub fn push_existing_tcp_packet(
        &mut self,
        packet: Vec<u8>,
        key: &SocketKey,
    ) -> Option<(u32, NicId)> {
        if is_ipv4_tcp_syn(&packet) {
            return None;
        }
        let &handle = self.flow_by_key.get(key)?;
        let (pid, nic) = {
            let flow = self.flows.get_mut(&handle)?;
            flow.last_active = Instant::now();
            (flow.pid, flow.nic())
        };
        self.push_ingress_packet(packet);
        self.poll_and_relay();
        Some((pid, nic))
    }

    /// Processes a single Wintun IPv4 TCP packet cleanly: routes packets belonging to an existing
    /// flow straight into `smoltcp`, creates a new flow only for initial `SYN` packets, recycles
    /// stale `TimeWait`/`Closed`/`Closing`/`LastAck` entries on fresh `SYN`, and ignores orphan
    /// non-SYN packets without allocating sockets.
    pub fn handle_tcp_packet(
        &mut self,
        packet: Vec<u8>,
        key: SocketKey,
        pid: u32,
        nic: NicId,
        policy: RoutePolicy,
        binding: NicBinding,
    ) {
        self.handle_tcp_packet_with_fallback(packet, key, pid, nic, policy, binding, None);
    }

    /// Like [`Self::handle_tcp_packet`], with an optional standby `(NicId, NicBinding)` fallback.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_tcp_packet_with_fallback(
        &mut self,
        packet: Vec<u8>,
        key: SocketKey,
        pid: u32,
        nic: NicId,
        policy: RoutePolicy,
        binding: NicBinding,
        fallback_binding: Option<(NicId, NicBinding)>,
    ) {
        let is_syn = is_ipv4_tcp_syn(&packet);
        if let Some(&handle) = self.flow_by_key.get(&key) {
            if let Some(flow) = self.flows.get_mut(&handle) {
                let state = self.sockets.get::<tcp::Socket<'_>>(handle).state();
                if is_syn
                    && matches!(
                        state,
                        TcpState::FinWait1
                            | TcpState::FinWait2
                            | TcpState::TimeWait
                            | TcpState::Closed
                            | TcpState::Closing
                            | TcpState::LastAck
                    )
                {
                    self.sockets.get_mut::<tcp::Socket<'_>>(handle).abort();
                    self.flows.remove(&handle);
                    self.flow_by_key.remove(&key);
                    let _ = self.iface.poll(self.smol_now(), &mut self.device, &mut self.sockets);
                    self.sockets.remove(handle);
                } else {
                    flow.last_active = Instant::now();
                    self.push_ingress_packet(packet);
                    self.poll_and_relay();
                    return;
                }
            } else {
                self.flow_by_key.remove(&key);
            }
        }

        if is_syn
            && self
                .open_tcp_flow_with_fallback(key, pid, nic, policy, Some(binding), fallback_binding)
                .is_ok()
        {
            self.push_ingress_packet(packet);
            self.poll_and_relay();
        }
    }

    /// Drives `smoltcp` polling, relays buffered bytes between active `smoltcp` sockets and async
    /// egress tasks, propagates FIN/RST cleanly, and reaps finished or idle zombie sockets.
    pub fn poll_and_relay(&mut self) {
        let now = self.smol_now();
        let _ = self.iface.poll(now, &mut self.device, &mut self.sockets);

        let now_inst = Instant::now();
        let mut finished = Vec::new();
        let mut scratch = [0u8; 32 * 1024];

        for (&handle, flow) in &mut self.flows {
            let sock = self.sockets.get_mut::<tcp::Socket<'_>>(handle);

            // 1. Drain buffered egress -> client chunks BEFORE checking `egress_abort` so final
            //    HTTPS response bytes queued ahead of a fast remote close/RST are delivered intact.
            let mut rx_drained = flow.from_egress_rx.is_none();
            if let Some(rx) = &mut flow.from_egress_rx {
                let mut eof = false;
                while sock.can_send() {
                    let (buf, mut off) = match flow.pending_from_egress.take() {
                        Some(pending) => pending,
                        None => match rx.try_recv() {
                            Ok(chunk) => (chunk, 0),
                            Err(mpsc::error::TryRecvError::Empty) => {
                                rx_drained = true;
                                break;
                            }
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                rx_drained = true;
                                eof = true;
                                break;
                            }
                        },
                    };

                    let mut throttled_or_full = false;
                    while off < buf.len() {
                        let avail = sock.send_capacity().saturating_sub(sock.send_queue());
                        if !sock.can_send() || avail == 0 {
                            throttled_or_full = true;
                            break;
                        }
                        let want = (buf.len() - off).min(avail).min(TCP_RX_ADMIT_SLICE);
                        let flow_nic = NicId(flow.active_nic.load(Ordering::Acquire));
                        let admitted = self.shaper.as_ref().map_or(true, |s| {
                            s.admit_rx(flow_nic, (flow.pid != 0).then_some(flow.pid), want as u64)
                        });
                        if !admitted {
                            throttled_or_full = true;
                            break;
                        }
                        match sock.send_slice(&buf[off..off + want]) {
                            Ok(0) | Err(_) => {
                                throttled_or_full = true;
                                break;
                            }
                            Ok(n) => {
                                flow.last_active = now_inst;
                                if let Some(hook) = &self.rx_hook {
                                    hook(flow.pid, flow_nic, n as u64);
                                }
                                off += n;
                            }
                        }
                    }

                    if off < buf.len() {
                        flow.pending_from_egress = Some((buf, off));
                    }
                    if throttled_or_full {
                        break;
                    }
                }
                if !rx_drained && flow.pending_from_egress.is_none() {
                    // Also check rx when `sock.can_send()` is false (e.g., `SynReceived`) so an
                    // early connect/bind failure (`egress_abort`) is never stranded unreaped.
                    match rx.try_recv() {
                        Ok(chunk) => {
                            flow.pending_from_egress = Some((chunk, 0));
                        }
                        Err(mpsc::error::TryRecvError::Empty) => {
                            rx_drained = true;
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            rx_drained = true;
                            eof = true;
                        }
                    }
                }
                if eof
                    && flow.pending_from_egress.is_none()
                    && !flow.egress_abort.load(Ordering::Acquire)
                    && !matches!(sock.state(), TcpState::Listen | TcpState::SynReceived)
                {
                    sock.close();
                    flow.from_egress_rx = None;
                    flow.last_active = now_inst;
                }
            }

            if flow.egress_abort.load(Ordering::Acquire)
                && flow.pending_from_egress.is_none()
                && rx_drained
                && sock.send_queue() == 0
            {
                sock.abort();
                finished.push((handle, flow.key));
                continue;
            }

            if let Some(tx) = &flow.to_egress_tx {
                let mut channel_closed = false;
                if let Some(unsent) = flow.pending_to_egress.take() {
                    match tx.try_send(unsent) {
                        Ok(()) => {
                            flow.last_active = now_inst;
                        }
                        Err(mpsc::error::TrySendError::Full(u)) => {
                            flow.pending_to_egress = Some(u);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            channel_closed = true;
                        }
                    }
                }
                if !channel_closed && flow.pending_to_egress.is_none() && sock.can_recv() {
                    while sock.can_recv() {
                        match sock.recv_slice(&mut scratch) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => match tx.try_send(scratch[..n].to_vec()) {
                                Ok(()) => {
                                    flow.last_active = now_inst;
                                }
                                Err(mpsc::error::TrySendError::Full(u)) => {
                                    flow.pending_to_egress = Some(u);
                                    break;
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    channel_closed = true;
                                    break;
                                }
                            },
                        }
                    }
                }
                if channel_closed {
                    sock.abort();
                    finished.push((handle, flow.key));
                    continue;
                }
            }

            // Only signal FIN to the outbound TCP writer once the client has actually closed
            // its half of the connection (never during `Listen` or `SynReceived`, before data arrives).
            let client_sent_fin = matches!(
                sock.state(),
                TcpState::CloseWait
                    | TcpState::LastAck
                    | TcpState::Closing
                    | TcpState::TimeWait
                    | TcpState::Closed
            );
            if client_sent_fin
                && !sock.can_recv()
                && flow.pending_to_egress.is_none()
                && flow.to_egress_tx.is_some()
            {
                flow.to_egress_tx = None;
            }

            let state = sock.state();
            let idle = now_inst.saturating_duration_since(flow.last_active);
            let age = now_inst.saturating_duration_since(flow.created_at);
            let timed_out = match state {
                TcpState::Closed if !sock.is_listening() => true,
                TcpState::Listen => age >= TCP_LISTEN_IDLE_TIMEOUT,
                TcpState::SynReceived
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::Closing
                | TcpState::LastAck
                | TcpState::TimeWait => idle >= TCP_HALF_CLOSED_IDLE_TIMEOUT,
                _ => idle >= TCP_ESTABLISHED_IDLE_TIMEOUT,
            };

            if timed_out {
                if !matches!(state, TcpState::Closed) {
                    sock.abort();
                }
                finished.push((handle, flow.key));
            }
        }

        if !finished.is_empty() {
            let _ = self.iface.poll(self.smol_now(), &mut self.device, &mut self.sockets);
            for (handle, key) in finished {
                self.flows.remove(&handle);
                if self.flow_by_key.get(&key) == Some(&handle) {
                    self.flow_by_key.remove(&key);
                }
                self.sockets.remove(handle);
            }
        }

        let _ = self.iface.poll(self.smol_now(), &mut self.device, &mut self.sockets);
    }

    /// Aborts all `Auto` / `AutoEco` ("AutoSmart") TCP flows bound to `failed_nic` and emits
    /// local `TCP RST` packets into Wintun so clients fail fast and reconnect on healthy backup links.
    pub fn flush_auto_smart_flows_for_nic(&mut self, failed_nic: NicId) -> usize {
        let targets: Vec<(SocketHandle, SocketKey)> = self
            .flows
            .iter()
            .filter_map(|(&handle, flow)| {
                let is_auto_smart = matches!(flow.policy, RoutePolicy::Auto | RoutePolicy::AutoEco);
                if flow.nic() == failed_nic && is_auto_smart {
                    Some((handle, flow.key))
                } else {
                    None
                }
            })
            .collect();

        let count = targets.len();
        for (handle, key) in &targets {
            let sock = self.sockets.get_mut::<tcp::Socket<'_>>(*handle);
            sock.abort();
            self.flows.remove(handle);
            if self.flow_by_key.get(key) == Some(handle) {
                self.flow_by_key.remove(key);
            }
        }

        if count > 0 {
            let _ = self.iface.poll(self.smol_now(), &mut self.device, &mut self.sockets);
            for (handle, _) in targets {
                self.sockets.remove(handle);
            }
        }
        count
    }

    pub fn flow_metadata(&self, handle: SocketHandle) -> Option<(SocketKey, u32, NicId, RoutePolicy)> {
        self.flows
            .get(&handle)
            .map(|f| (f.key, f.pid, f.nic(), f.policy))
    }
}

/// Active stateful UDP NAT session tracked in `UdpNatTable`.
pub struct UdpNatSession {
    pub pid: u32,
    pub nic: NicId,
    pub policy: RoutePolicy,
    pub ttl: Duration,
    pub created_at: Instant,
    pub last_active: Instant,
    binding: Option<NicBinding>,
    egress_socket: Option<Arc<tokio::net::UdpSocket>>,
    recv_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for UdpNatSession {
    fn drop(&mut self) {
        if let Some(task) = self.recv_task.take() {
            task.abort();
        }
    }
}

/// Computes idle TTL for a UDP session (`30s` for port 53 DNS, `120s` for general UDP).
pub const fn udp_ttl_for_port(dst_port: u16) -> Duration {
    if dst_port == 53 {
        UDP_DNS_TTL
    } else {
        UDP_GENERAL_TTL
    }
}

/// Stateful UDP NAT table (`DashMap`) capped at `512` concurrent sessions per PID with LRU eviction
/// and periodic `5s` TTL expiration.
pub struct UdpNatTable {
    sessions: Arc<DashMap<SocketKey, UdpNatSession>>,
    max_per_pid: usize,
    shaper: Option<Arc<HtbShaper>>,
    rx_hook: Option<RxBytesHook>,
}

impl Default for UdpNatTable {
    fn default() -> Self {
        Self::new(MAX_UDP_SESSIONS_PER_PID)
    }
}

impl UdpNatTable {
    pub fn new(max_per_pid: usize) -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            max_per_pid: max_per_pid.max(1),
            shaper: None,
            rx_hook: None,
        }
    }

    /// Attaches an `HtbShaper` to account and enforce RX limits on inbound UDP replies.
    pub fn with_shaper(mut self, shaper: Arc<HtbShaper>) -> Self {
        self.shaper = Some(shaper);
        self
    }

    /// Attaches a callback notified for every admitted inbound UDP reply packet.
    pub fn with_rx_hook(mut self, hook: RxBytesHook) -> Self {
        self.rx_hook = Some(hook);
        self
    }

    pub fn total_sessions(&self) -> usize {
        self.sessions.len()
    }

    pub fn pid_session_count(&self, pid: u32) -> usize {
        self.sessions.iter().filter(|e| e.value().pid == pid).count()
    }

    pub fn contains_key(&self, key: &SocketKey) -> bool {
        self.sessions.contains_key(key)
    }

    fn evict_lru_for_pid_if_needed(&self, pid: u32) {
        loop {
            let mut count = 0usize;
            let mut oldest: Option<(SocketKey, Instant)> = None;
            for entry in self.sessions.iter() {
                if entry.value().pid == pid {
                    count += 1;
                    let ts = entry.value().last_active;
                    let replace = match oldest {
                        Some((_, prev_ts)) => ts < prev_ts,
                        None => true,
                    };
                    if replace {
                        oldest = Some((*entry.key(), ts));
                    }
                }
            }
            if count < self.max_per_pid {
                break;
            }
            if let Some((evict_key, _)) = oldest {
                self.sessions.remove(&evict_key);
            } else {
                break;
            }
        }
    }

    /// Inserts or refreshes a UDP NAT session at timestamp `now`, enforcing per-PID LRU cap.
    pub fn upsert_session(
        &self,
        key: SocketKey,
        pid: u32,
        nic: NicId,
        policy: RoutePolicy,
        now: Instant,
    ) {
        if let Some(mut existing) = self.sessions.get_mut(&key) {
            existing.last_active = now;
            existing.nic = nic;
            existing.policy = policy;
            return;
        }

        self.evict_lru_for_pid_if_needed(pid);
        self.sessions.insert(
            key,
            UdpNatSession {
                pid,
                nic,
                policy,
                ttl: udp_ttl_for_port(key.dst_port),
                created_at: now,
                last_active: now,
                binding: None,
                egress_socket: None,
                recv_task: None,
            },
        );
    }

    /// Forwards a Wintun UDP datagram through a NIC-bound `UdpSocket`, creating the NAT entry and
    /// reply pump on first packet (and transparently rebinding if `nic` or local DHCP IP changed).
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_datagram(
        &self,
        key: SocketKey,
        pid: u32,
        nic: NicId,
        policy: RoutePolicy,
        binding: NicBinding,
        payload: &[u8],
        wintun_tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    ) -> Result<(), StackError> {
        let binding_changed = self
            .sessions
            .get(&key)
            .is_some_and(|s| s.nic != nic || (s.binding.is_some() && s.binding != Some(binding)));
        if binding_changed {
            self.sessions.remove(&key);
        }

        let now = Instant::now();
        self.upsert_session(key, pid, nic, policy, now);

        let sock = if let Some(existing) = self
            .sessions
            .get(&key)
            .and_then(|s| s.egress_socket.clone())
        {
            existing
        } else {
            let bound = Arc::new(bind_udp_socket(&binding)?);
            let task_shaper = self.shaper.clone();
            let task_rx_hook = self.rx_hook.clone();
            let recv_task = wintun_tx.map(|tx| {
                let recv_sock = Arc::clone(&bound);
                let sessions_ref = Arc::clone(&self.sessions);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_536];
                    loop {
                        match recv_sock.recv_from(&mut buf).await {
                            Ok((n, remote)) => {
                                if let Some(mut entry) = sessions_ref.get_mut(&key) {
                                    entry.last_active = Instant::now();
                                }
                                if let (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) =
                                    (remote.ip(), key.src_ip)
                                {
                                    if let Some(pkt) = build_ipv4_udp_packet(
                                        src_v4,
                                        remote.port(),
                                        dst_v4,
                                        key.src_port,
                                        &buf[..n],
                                    ) {
                                        let pkt_len = pkt.len() as u64;
                                        let admitted = task_shaper.as_ref().map_or(true, |s| {
                                            s.admit_rx(nic, (pid != 0).then_some(pid), pkt_len)
                                        });
                                        if !admitted {
                                            continue;
                                        }
                                        if let Some(hook) = &task_rx_hook {
                                            hook(pid, nic, pkt_len);
                                        }
                                        if tx.try_send(pkt).is_err() {
                                            // Drop-tail on Wintun egress saturation.
                                        }
                                    }
                                }
                            }
                            Err(err) if err.kind() == ErrorKind::ConnectionReset => {
                                // Windows raises WSAECONNRESET (10054) on connected/unconnected UDP sockets
                                // after an ICMP Port Unreachable; ignore so subsequent replies survive.
                                continue;
                            }
                            Err(_) => break,
                        }
                    }

                    let still_owns_entry = sessions_ref
                        .get(&key)
                        .and_then(|s| {
                            s.egress_socket
                                .as_ref()
                                .map(|sock| Arc::ptr_eq(sock, &recv_sock))
                        })
                        .unwrap_or(false);
                    if still_owns_entry {
                        sessions_ref.remove(&key);
                    }
                })
            });

            if let Some(mut entry) = self.sessions.get_mut(&key) {
                if entry.egress_socket.is_none() {
                    entry.binding = Some(binding);
                    entry.egress_socket = Some(Arc::clone(&bound));
                    entry.recv_task = recv_task;
                } else if let Some(task) = recv_task {
                    task.abort();
                }
            }
            bound
        };

        let remote = SocketAddr::new(key.dst_ip, key.dst_port);
        sock.send_to(payload, remote).await?;
        Ok(())
    }

    /// Removes all UDP NAT sessions whose idle duration has reached or exceeded their TTL (`30s` DNS / `120s` general).
    pub fn reap_expired(&self, now: Instant) -> usize {
        let expired: Vec<SocketKey> = self
            .sessions
            .iter()
            .filter_map(|entry| {
                let idle = now.saturating_duration_since(entry.value().last_active);
                if idle >= entry.value().ttl {
                    Some(*entry.key())
                } else {
                    None
                }
            })
            .collect();

        let count = expired.len();
        for key in expired {
            self.sessions.remove(&key);
        }
        count
    }

    /// Aborts and removes all active UDP NAT sessions so reply pump tasks drop any channel senders immediately.
    pub fn clear(&self) {
        let keys: Vec<SocketKey> = self.sessions.iter().map(|e| *e.key()).collect();
        for key in keys {
            self.sessions.remove(&key);
        }
    }

    /// Evicts all UDP NAT sessions currently bound to `nic` (e.g., on DHCP IP renewal or NIC disconnect).
    pub fn evict_nic(&self, nic: NicId) {
        let keys: Vec<SocketKey> = self
            .sessions
            .iter()
            .filter_map(|e| (e.value().nic == nic).then_some(*e.key()))
            .collect();
        for key in keys {
            self.sessions.remove(&key);
        }
    }

    /// Spawns a periodic 5-second TTL reaper task (`UDP_REAPER_INTERVAL`).
    pub fn spawn_reaper(self: &Arc<Self>, shutdown: Arc<AtomicBool>) -> tokio::task::JoinHandle<()> {
        let table = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(UDP_REAPER_INTERVAL);
            loop {
                ticker.tick().await;
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let _ = table.reap_expired(Instant::now());
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_udp_key(sport: u16, dport: u16) -> SocketKey {
        SocketKey {
            proto: Proto::Udp,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: sport,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: dport,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_ipv4_tcp_segment(
        src_ip: Ipv4Addr,
        sport: u16,
        dst_ip: Ipv4Addr,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len: u16 = (40 + payload.len()) as u16;
        let mut pkt = Vec::with_capacity(total_len as usize);
        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0x4000u16.to_be_bytes());
        pkt.push(64);
        pkt.push(6); // TCP
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&src_ip.octets());
        pkt.extend_from_slice(&dst_ip.octets());
        let ip_csum = internet_checksum(0, &pkt[0..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        // TCP header (20 bytes)
        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&ack.to_be_bytes());
        pkt.push(0x50); // data offset 5 (20 bytes)
        pkt.push(flags);
        pkt.extend_from_slice(&65535u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
        pkt.extend_from_slice(&0u16.to_be_bytes()); // urgent
        pkt.extend_from_slice(payload);

        let mut pseudo: u32 = 0;
        for chunk in src_ip
            .octets()
            .chunks_exact(2)
            .chain(dst_ip.octets().chunks_exact(2))
        {
            pseudo += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        pseudo += 6u32 + (20 + payload.len()) as u32;
        let tcp_csum = internet_checksum(pseudo, &pkt[20..]);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    fn build_ipv4_tcp_syn(src_ip: Ipv4Addr, sport: u16, dst_ip: Ipv4Addr, dport: u16) -> Vec<u8> {
        build_ipv4_tcp_segment(src_ip, sport, dst_ip, dport, 1000, 0, 0x02, &[])
    }

    #[test]
    fn parses_ipv4_udp_and_tcp_5tuples_and_roundtrips_udp() {
        let src = Ipv4Addr::new(10, 10, 0, 5);
        let dst = Ipv4Addr::new(8, 8, 8, 8);
        let payload = b"\x12\x34dns-query";
        let Some(udp_pkt) = build_ipv4_udp_packet(src, 55111, dst, 53, payload) else {
            panic!("valid UDP packet must build");
        };

        let parsed_udp = parse_ipv4_udp_datagram(&udp_pkt);
        assert_eq!(
            parsed_udp,
            Some((
                SocketKey {
                    proto: Proto::Udp,
                    src_ip: IpAddr::V4(src),
                    src_port: 55111,
                    dst_ip: IpAddr::V4(dst),
                    dst_port: 53,
                },
                payload.as_slice()
            ))
        );

        let tcp_pkt = build_ipv4_tcp_syn(src, 49000, dst, 443);
        let parsed_tcp = parse_ipv4_5tuple(&tcp_pkt);
        assert_eq!(
            parsed_tcp,
            Some((
                SocketKey {
                    proto: Proto::Tcp,
                    src_ip: IpAddr::V4(src),
                    src_port: 49000,
                    dst_ip: IpAddr::V4(dst),
                    dst_port: 443,
                },
                20
            ))
        );

        assert!(parse_ipv4_5tuple(&[0x45, 0x00]).is_none());
    }

    #[test]
    fn smoltcp_allocates_512kb_bdp_buffers_and_flushes_rst_on_auto_failover() {
        let mut stack = TcpStackEngine::new(1500);
        let nic_wifi = NicId(1);
        let nic_eth = NicId(2);
        let src = Ipv4Addr::new(10, 0, 0, 10);
        let dst = Ipv4Addr::new(93, 184, 216, 34);

        let key_auto = SocketKey {
            proto: Proto::Tcp,
            src_ip: IpAddr::V4(src),
            src_port: 50001,
            dst_ip: IpAddr::V4(dst),
            dst_port: 443,
        };
        let key_pinned = SocketKey {
            proto: Proto::Tcp,
            src_ip: IpAddr::V4(src),
            src_port: 50002,
            dst_ip: IpAddr::V4(dst),
            dst_port: 8443,
        };

        let Ok(h_auto) = stack.open_tcp_flow(key_auto, 111, nic_wifi, RoutePolicy::Auto, None) else {
            panic!("open_tcp_flow auto must succeed");
        };
        let Ok(h_pinned) =
            stack.open_tcp_flow(key_pinned, 222, nic_wifi, RoutePolicy::Pin(nic_wifi), None)
        else {
            panic!("open_tcp_flow pinned must succeed");
        };
        assert_ne!(nic_wifi, nic_eth);

        assert_eq!(
            stack.socket_buffer_capacities(h_auto),
            Some((TCP_RING_BUFFER_BYTES, TCP_RING_BUFFER_BYTES))
        );
        const {
            assert!(TCP_RING_BUFFER_BYTES >= 512 * 1024);
        }

        // Complete SYN -> SYN-ACK handshake on `key_auto` so abort() generates an active TCP RST packet.
        stack.push_ingress_packet(build_ipv4_tcp_syn(src, 50001, dst, 443));
        stack.poll_and_relay();
        assert!(stack.pop_egress_packet().is_some()); // SYN-ACK emitted

        let flushed = stack.flush_auto_smart_flows_for_nic(nic_wifi);
        assert_eq!(flushed, 1);
        assert_eq!(stack.active_flow_count(), 1);
        assert_eq!(stack.socket_state(h_auto), TcpState::Closed);
        assert_eq!(stack.socket_state(h_pinned), TcpState::Listen);

        // Verify RST packet was queued on egress after abort().
        let rst_pkt = stack.pop_egress_packet();
        assert!(rst_pkt.is_some());
        if let Some(pkt) = rst_pkt {
            assert!(pkt.len() >= 40);
            assert_eq!(pkt[9], 6); // TCP
            assert_ne!(pkt[33] & 0x04, 0); // RST flag set
        }
    }

    #[test]
    fn udp_nat_enforces_512_per_pid_lru_and_ttl_reaping() {
        let nat = UdpNatTable::default();
        let nic = NicId(1);
        let t0 = Instant::now();

        // Insert 512 general UDP sessions for PID 100 (`sport = 10000..10512`).
        for i in 0..MAX_UDP_SESSIONS_PER_PID {
            let sport = 10_000 + i as u16;
            nat.upsert_session(
                make_udp_key(sport, 443),
                100,
                nic,
                RoutePolicy::Auto,
                t0 + Duration::from_millis(i as u64),
            );
        }
        assert_eq!(nat.pid_session_count(100), MAX_UDP_SESSIONS_PER_PID);

        // Refresh the oldest entry (sport=10000), making sport=10001 the true LRU victim.
        nat.upsert_session(
            make_udp_key(10_000, 443),
            100,
            nic,
            RoutePolicy::Auto,
            t0 + Duration::from_secs(1),
        );

        // Insert session #513 for PID 100 -> must evict sport=10001, keeping count at 512.
        nat.upsert_session(
            make_udp_key(20_000, 443),
            100,
            nic,
            RoutePolicy::Auto,
            t0 + Duration::from_secs(2),
        );
        assert_eq!(nat.pid_session_count(100), MAX_UDP_SESSIONS_PER_PID);
        assert!(!nat.contains_key(&make_udp_key(10_001, 443)));
        assert!(nat.contains_key(&make_udp_key(10_000, 443)));
        assert!(nat.contains_key(&make_udp_key(20_000, 443)));

        // DNS (30s TTL) vs General (120s TTL) reaping test on PID 200.
        let dns_key = make_udp_key(30_000, 53);
        let gen_key = make_udp_key(30_001, 8080);
        nat.upsert_session(dns_key, 200, nic, RoutePolicy::Auto, t0);
        nat.upsert_session(gen_key, 200, nic, RoutePolicy::Auto, t0);

        // At +35s, DNS expires while general UDP remains alive.
        let reaped_35 = nat.reap_expired(t0 + Duration::from_secs(35));
        assert!(reaped_35 >= 1);
        assert!(!nat.contains_key(&dns_key));
        assert!(nat.contains_key(&gen_key));

        // At +125s, general UDP also expires.
        let reaped_125 = nat.reap_expired(t0 + Duration::from_secs(125));
        assert!(reaped_125 >= 1);
        assert!(!nat.contains_key(&gen_key));
        assert_eq!(nat.total_sessions(), 0);
    }

    #[test]
    fn return_udp_dns_packet_has_valid_ipv4_and_udp_checksums() {
        let dns_server = Ipv4Addr::new(1, 1, 1, 1);
        let client_ip = Ipv4Addr::new(100, 64, 250, 2);

        // Test both even-length and odd-length DNS reply payloads.
        let even_payload = b"\xaa\xbb\x81\x80\x00\x01\x00\x01";
        let Some(even_pkt) = build_ipv4_udp_packet(dns_server, 53, client_ip, 54321, even_payload)
        else {
            panic!("even DNS reply packet must build");
        };
        assert_eq!(even_pkt[8], 64);
        assert_eq!(
            u16::from_be_bytes([even_pkt[2], even_pkt[3]]) as usize,
            20 + 8 + even_payload.len()
        );
        assert!(verify_ipv4_udp_checksums(&even_pkt));
        assert!(parse_ipv4_udp_datagram(&even_pkt).is_some());

        let odd_payload = b"\xaa\xbb\x81\x80\x00\x01\x00\x01\xff";
        let Some(odd_pkt) = build_ipv4_udp_packet(dns_server, 53, client_ip, 54322, odd_payload)
        else {
            panic!("odd DNS reply packet must build");
        };
        assert!(verify_ipv4_udp_checksums(&odd_pkt));

        // Corrupt a payload byte and verify checksum check catches it.
        let mut corrupted = odd_pkt.clone();
        corrupted[28] ^= 0x01;
        assert!(!verify_ipv4_udp_checksums(&corrupted));
    }

    #[test]
    fn filters_multicast_broadcast_link_local_and_loopback_destinations() {
        assert!(is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251))));
        assert!(is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 252))));
        assert!(is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250))));
        assert!(is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))));
        assert!(is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(169, 254, 82, 74))));
        assert!(is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));

        assert!(!is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1))));
        assert!(!is_non_routable_noise_dest(IpAddr::V4(Ipv4Addr::new(100, 64, 250, 2))));
    }

    #[tokio::test]
    async fn tcp_stack_only_opens_on_syn_deduplicates_flows_and_reaps_closed_egress() {
        let mut stack = TcpStackEngine::new(1500);
        let src = Ipv4Addr::new(100, 64, 250, 2);
        let dst = Ipv4Addr::new(1, 1, 1, 1);
        let nic = NicId(14);
        let binding = NicBinding {
            if_index: 14,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let key = SocketKey {
            proto: Proto::Tcp,
            src_ip: IpAddr::V4(src),
            src_port: 51111,
            dst_ip: IpAddr::V4(dst),
            dst_port: 443,
        };

        // 1. Orphan non-SYN (e.g., plain ACK) must be ignored without allocating a flow.
        let mut ack_pkt = build_ipv4_tcp_syn(src, 51111, dst, 443);
        ack_pkt[33] = 0x10; // ACK only, no SYN
        assert!(!is_ipv4_tcp_syn(&ack_pkt));
        stack.handle_tcp_packet(ack_pkt, key, 100, nic, RoutePolicy::Auto, binding);
        assert_eq!(stack.active_flow_count(), 0);

        // 2. Initial SYN opens exactly 1 flow and emits SYN-ACK; duplicate SYN reuses it.
        let syn_pkt = build_ipv4_tcp_syn(src, 51111, dst, 443);
        assert!(is_ipv4_tcp_syn(&syn_pkt));
        stack.handle_tcp_packet(syn_pkt.clone(), key, 100, nic, RoutePolicy::Auto, binding);
        assert_eq!(stack.active_flow_count(), 1);
        assert!(stack.pop_egress_packet().is_some()); // SYN-ACK generated

        stack.handle_tcp_packet(syn_pkt, key, 100, nic, RoutePolicy::Auto, binding);
        assert_eq!(stack.active_flow_count(), 1);

        // 3. Simulated egress abort/close reaps flow cleanly on next poll.
        if let Some(flow) = stack.flows.values().next() {
            flow.egress_abort.store(true, Ordering::Release);
        }
        stack.poll_and_relay();
        assert_eq!(stack.active_flow_count(), 0);
        assert!(stack.flow_by_key.is_empty());
    }

    #[test]
    fn egress_health_tracker_flags_stalled_nic_after_consecutive_failures_and_resets_on_success() {
        let tracker = EgressHealthTracker::new();
        let wifi = NicId(14);

        assert_eq!(tracker.record_failure(wifi), 1);
        assert_eq!(tracker.record_failure(wifi), 2);
        assert!(tracker.take_stalled_nics(DATA_PLANE_STALL_THRESHOLD).is_empty());

        // A single success resets consecutive failure count back to 0.
        tracker.record_success(wifi);
        assert_eq!(tracker.record_failure(wifi), 1);
        assert!(tracker.take_stalled_nics(DATA_PLANE_STALL_THRESHOLD).is_empty());

        // Reach DATA_PLANE_STALL_THRESHOLD (5) -> NIC is flagged and counter resets.
        assert_eq!(tracker.record_failure(wifi), 2);
        assert_eq!(tracker.record_failure(wifi), 3);
        assert_eq!(tracker.record_failure(wifi), 4);
        assert_eq!(tracker.record_failure(wifi), 5);
        assert_eq!(tracker.take_stalled_nics(DATA_PLANE_STALL_THRESHOLD), vec![wifi]);
        assert!(tracker.take_stalled_nics(DATA_PLANE_STALL_THRESHOLD).is_empty());
    }

    #[test]
    fn connection_refused_is_not_classified_as_nic_stall() {
        assert!(!is_nic_stall_io_error(ErrorKind::ConnectionRefused));
        assert!(is_nic_stall_io_error(ErrorKind::TimedOut));
        assert!(is_nic_stall_io_error(ErrorKind::AddrNotAvailable));
        assert!(is_nic_stall_io_error(ErrorKind::BrokenPipe));
    }

    #[tokio::test]
    async fn tcp_flow_preserves_to_egress_tx_during_syn_received_and_relays_on_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("loopback bind failed: {e}"));
        let srv_port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("local_addr failed: {e}"))
            .port();

        let srv_task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf).await {
                if n > 0 {
                    let mut reply = b"PONG:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = stream.write_all(&reply).await;
                    let _ = stream.shutdown().await;
                }
            }
        });

        let mut stack = TcpStackEngine::new(1500);
        let src = Ipv4Addr::new(100, 64, 250, 2);
        let dst = Ipv4Addr::new(127, 0, 0, 1);
        let nic = NicId(1);
        let binding = NicBinding {
            if_index: 1,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let key = SocketKey {
            proto: Proto::Tcp,
            src_ip: IpAddr::V4(src),
            src_port: 52000,
            dst_ip: IpAddr::V4(dst),
            dst_port: srv_port,
        };

        // Step 1: SYN transitions socket into SynReceived and MUST NOT drop `to_egress_tx`.
        let syn = build_ipv4_tcp_syn(src, 52000, dst, srv_port);
        stack.handle_tcp_packet(syn, key, 777, nic, RoutePolicy::Auto, binding);
        let Some(&handle) = stack.flow_by_key.get(&key) else {
            panic!("expected flow handle after SYN");
        };
        assert_eq!(stack.socket_state(handle), TcpState::SynReceived);
        assert!(
            stack.flows[&handle].to_egress_tx.is_some(),
            "to_egress_tx must remain open during SynReceived so writer never sends premature FIN"
        );

        let Some(synack) = stack.pop_egress_packet() else {
            panic!("expected SYN-ACK packet from smoltcp");
        };
        let ihl = ((synack[0] & 0x0F) as usize) * 4;
        let srv_seq = u32::from_be_bytes([
            synack[ihl + 4],
            synack[ihl + 5],
            synack[ihl + 6],
            synack[ihl + 7],
        ]);

        // Step 2: Complete 3-way handshake with ACK + PSH payload and verify bidirectional relay.
        let data_pkt = build_ipv4_tcp_segment(
            src,
            52000,
            dst,
            srv_port,
            1001,
            srv_seq.wrapping_add(1),
            0x18,
            b"PING",
        );
        stack.handle_tcp_packet(data_pkt, key, 777, nic, RoutePolicy::Auto, binding);

        let mut received_back = Vec::new();
        for _ in 0..100 {
            stack.poll_and_relay();
            while let Some(out) = stack.pop_egress_packet() {
                if out.len() >= 40 && out[9] == 6 {
                    let o_ihl = ((out[0] & 0x0F) as usize) * 4;
                    let o_tot = u16::from_be_bytes([out[2], out[3]]) as usize;
                    let o_doff = ((out[o_ihl + 12] >> 4) as usize) * 4;
                    let pay_start = o_ihl + o_doff;
                    if o_tot > pay_start && o_tot <= out.len() {
                        received_back.extend_from_slice(&out[pay_start..o_tot]);
                    }
                }
            }
            if received_back == b"PONG:PING" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        assert_eq!(received_back, b"PONG:PING");
        let _ = tokio::time::timeout(Duration::from_secs(1), srv_task).await;
    }

    #[tokio::test]
    async fn egress_abort_drains_buffered_from_egress_chunks_before_aborting() {
        let mut stack = TcpStackEngine::new(1500);
        let src = Ipv4Addr::new(100, 64, 250, 2);
        let dst = Ipv4Addr::new(93, 184, 216, 34);
        let nic = NicId(14);
        let key = SocketKey {
            proto: Proto::Tcp,
            src_ip: IpAddr::V4(src),
            src_port: 53111,
            dst_ip: IpAddr::V4(dst),
            dst_port: 443,
        };

        let Ok(handle) = stack.open_tcp_flow(key, 100, nic, RoutePolicy::Auto, None) else {
            panic!("open_tcp_flow must succeed");
        };

        // Complete 3-way handshake -> Established.
        stack.push_ingress_packet(build_ipv4_tcp_syn(src, 53111, dst, 443));
        stack.poll_and_relay();
        let Some(synack) = stack.pop_egress_packet() else {
            panic!("expected SYN-ACK");
        };
        let ihl = ((synack[0] & 0x0F) as usize) * 4;
        let srv_seq = u32::from_be_bytes([
            synack[ihl + 4],
            synack[ihl + 5],
            synack[ihl + 6],
            synack[ihl + 7],
        ]);
        stack.push_ingress_packet(build_ipv4_tcp_segment(
            src,
            53111,
            dst,
            443,
            1001,
            srv_seq.wrapping_add(1),
            0x10,
            &[],
        ));
        stack.poll_and_relay();
        while stack.pop_egress_packet().is_some() {}

        // Queue buffered response data and set `egress_abort = true` simultaneously (simulating fast server RST after send).
        let (tx, rx) = mpsc::channel(8);
        tx.send(b"HTTP/1.1 200 OK\r\n\r\nOK".to_vec())
            .await
            .unwrap_or_else(|e| panic!("send failed: {e}"));
        drop(tx);
        if let Some(flow) = stack.flows.get_mut(&handle) {
            flow.from_egress_rx = Some(rx);
            flow.egress_abort.store(true, Ordering::Release);
        }

        stack.poll_and_relay();

        let mut drained_payload = Vec::new();
        while let Some(out) = stack.pop_egress_packet() {
            if out.len() >= 40 && out[9] == 6 {
                let o_ihl = ((out[0] & 0x0F) as usize) * 4;
                let o_tot = u16::from_be_bytes([out[2], out[3]]) as usize;
                let o_doff = ((out[o_ihl + 12] >> 4) as usize) * 4;
                let pay_start = o_ihl + o_doff;
                if o_tot > pay_start && o_tot <= out.len() {
                    drained_payload.extend_from_slice(&out[pay_start..o_tot]);
                }
            }
        }
        assert_eq!(drained_payload, b"HTTP/1.1 200 OK\r\n\r\nOK");

        // Once client ACKs the transmitted payload bytes (`send_queue == 0`), pending abort completes.
        stack.push_ingress_packet(build_ipv4_tcp_segment(
            src,
            53111,
            dst,
            443,
            1001,
            srv_seq.wrapping_add(1 + drained_payload.len() as u32),
            0x10,
            &[],
        ));
        stack.poll_and_relay();

        let mut saw_rst = false;
        while let Some(out) = stack.pop_egress_packet() {
            if out.len() >= 40 && out[9] == 6 {
                let o_ihl = ((out[0] & 0x0F) as usize) * 4;
                let flags = out[o_ihl + 13];
                if (flags & 0x04) != 0 {
                    saw_rst = true;
                }
            }
        }
        assert!(saw_rst);
        assert_eq!(stack.active_flow_count(), 0);
    }

    #[test]
    fn tcp_stack_allows_fast_syn_reuse_over_time_wait_or_closing_flow() {
        let mut stack = TcpStackEngine::new(1500);
        let src = Ipv4Addr::new(100, 64, 250, 2);
        let dst = Ipv4Addr::new(1, 1, 1, 1);
        let nic = NicId(14);
        let binding = NicBinding {
            if_index: 14,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let key = SocketKey {
            proto: Proto::Tcp,
            src_ip: IpAddr::V4(src),
            src_port: 54000,
            dst_ip: IpAddr::V4(dst),
            dst_port: 443,
        };

        let syn1 = build_ipv4_tcp_syn(src, 54000, dst, 443);
        stack.handle_tcp_packet(syn1, key, 200, nic, RoutePolicy::Auto, binding);
        let Some(&old_handle) = stack.flow_by_key.get(&key) else {
            panic!("first SYN must create flow");
        };
        while stack.pop_egress_packet().is_some() {}

        // Abort/close socket on client side while keeping stale handle mapped briefly -> Closing/Closed state.
        stack.sockets.get_mut::<tcp::Socket<'_>>(old_handle).close();
        assert_ne!(stack.socket_state(old_handle), TcpState::SynReceived);

        // Fresh SYN on the exact same 5-tuple must recycle the old Closing/Closed handle and emit SYN-ACK.
        let syn2 = build_ipv4_tcp_syn(src, 54000, dst, 443);
        stack.handle_tcp_packet(syn2, key, 200, nic, RoutePolicy::Auto, binding);
        let Some(&new_handle) = stack.flow_by_key.get(&key) else {
            panic!("second SYN must create fresh flow");
        };
        assert_eq!(stack.active_flow_count(), 1);
        assert_eq!(stack.socket_state(new_handle), TcpState::SynReceived);
        assert!(stack.pop_egress_packet().is_some());
    }

    #[tokio::test]
    async fn tcp_download_relay_accounts_rx_bytes_and_rates_without_dropping_under_cap() {
        use std::sync::atomic::AtomicU64;

        let payload_len: usize = 36_000;
        let expected_payload = vec![b'D'; payload_len];
        let server_payload = expected_payload.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("loopback bind failed: {e}"));
        let srv_port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("local_addr failed: {e}"))
            .port();

        let srv_task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let _ = stream.write_all(&server_payload).await;
            let _ = stream.shutdown().await;
        });

        let shaper = Arc::new(HtbShaper::new());
        let nic = NicId(14);
        let pid = 4242u32;
        // 50 KB/s PID cap gives a 10 KB bucket burst (< 16 KB), proving 1500B slices never deadlock.
        shaper.set_nic_limits_bps(nic, 100_000, 0);
        shaper.set_pid_limits_kbps(pid, 50, 0);

        let hook_bytes = Arc::new(AtomicU64::new(0));
        let hook_counter = Arc::clone(&hook_bytes);
        let hook: RxBytesHook = Arc::new(move |got_pid, got_nic, bytes| {
            assert_eq!(got_pid, pid);
            assert_eq!(got_nic, nic);
            hook_counter.fetch_add(bytes, Ordering::Relaxed);
        });

        let mut stack = TcpStackEngine::new(1500)
            .with_shaper(Arc::clone(&shaper))
            .with_rx_hook(hook);

        let src = Ipv4Addr::new(100, 64, 250, 2);
        let dst = Ipv4Addr::new(127, 0, 0, 1);
        let client_port = 52100u16;
        let binding = NicBinding {
            if_index: 1,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let key = SocketKey {
            proto: Proto::Tcp,
            src_ip: IpAddr::V4(src),
            src_port: client_port,
            dst_ip: IpAddr::V4(dst),
            dst_port: srv_port,
        };

        let syn = build_ipv4_tcp_syn(src, client_port, dst, srv_port);
        stack.handle_tcp_packet(syn, key, pid, nic, RoutePolicy::Auto, binding);
        let Some(synack) = stack.pop_egress_packet() else {
            panic!("expected SYN-ACK packet from smoltcp");
        };
        let ihl = ((synack[0] & 0x0F) as usize) * 4;
        let srv_seq = u32::from_be_bytes([
            synack[ihl + 4],
            synack[ihl + 5],
            synack[ihl + 6],
            synack[ihl + 7],
        ]);

        // Complete 3-way handshake -> Established.
        let ack = build_ipv4_tcp_segment(
            src,
            client_port,
            dst,
            srv_port,
            1001,
            srv_seq.wrapping_add(1),
            0x10,
            &[],
        );
        stack.handle_tcp_packet(ack, key, pid, nic, RoutePolicy::Auto, binding);

        let mut received = Vec::with_capacity(payload_len);
        for _ in 0..400 {
            stack.poll_and_relay();
            let before = received.len();
            while let Some(out) = stack.pop_egress_packet() {
                if out.len() >= 40 && out[9] == 6 {
                    let o_ihl = ((out[0] & 0x0F) as usize) * 4;
                    let o_tot = u16::from_be_bytes([out[2], out[3]]) as usize;
                    let o_doff = ((out[o_ihl + 12] >> 4) as usize) * 4;
                    let pay_start = o_ihl + o_doff;
                    if o_tot > pay_start && o_tot <= out.len() {
                        received.extend_from_slice(&out[pay_start..o_tot]);
                    }
                }
            }
            if received.len() > before {
                let next_ack = build_ipv4_tcp_segment(
                    src,
                    client_port,
                    dst,
                    srv_port,
                    1001,
                    srv_seq.wrapping_add(1 + received.len() as u32),
                    0x10,
                    &[],
                );
                stack.handle_tcp_packet(next_ack, key, pid, nic, RoutePolicy::Auto, binding);
            }
            if received.len() >= payload_len {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        assert_eq!(received.len(), payload_len);
        assert_eq!(received, expected_payload);
        assert_eq!(hook_bytes.load(Ordering::Relaxed), payload_len as u64);

        let nic_st_before_sample = shaper.nic_stats(nic);
        let pid_st_before_sample = shaper.pid_stats(pid);
        assert_eq!(nic_st_before_sample.rx_bytes, payload_len as u64);
        assert_eq!(pid_st_before_sample.rx_bytes, payload_len as u64);
        assert_eq!(nic_st_before_sample.tx_bytes, 0);
        assert_eq!(pid_st_before_sample.tx_bytes, 0);

        shaper.sample_rates(Duration::from_millis(250));
        let nic_st = shaper.nic_stats(nic);
        let pid_st = shaper.pid_stats(pid);
        assert_eq!(nic_st.rx_bps, (payload_len as u64) * 4);
        assert_eq!(pid_st.rx_bps, (payload_len as u64) * 4);
        assert_eq!(nic_st.tx_bps, 0);

        let _ = tokio::time::timeout(Duration::from_secs(1), srv_task).await;
    }

    #[tokio::test]
    async fn udp_nat_reply_accounts_rx_bytes_and_enforces_rx_cap() {
        use std::sync::atomic::AtomicU64;

        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("udp echo bind failed: {e}"));
        let echo_addr = echo
            .local_addr()
            .unwrap_or_else(|e| panic!("udp local_addr failed: {e}"));

        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            for _ in 0..2 {
                if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&buf[..n], peer).await;
                }
            }
        });

        let shaper = Arc::new(HtbShaper::new());
        let nic = NicId(15);
        let pid = 7331u32;
        let hook_bytes = Arc::new(AtomicU64::new(0));
        let hook_counter = Arc::clone(&hook_bytes);
        let hook: RxBytesHook = Arc::new(move |got_pid, got_nic, bytes| {
            assert_eq!(got_pid, pid);
            assert_eq!(got_nic, nic);
            hook_counter.fetch_add(bytes, Ordering::Relaxed);
        });

        let nat = UdpNatTable::new(16)
            .with_shaper(Arc::clone(&shaper))
            .with_rx_hook(hook);

        let (egress_tx, egress_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(16);
        let key = SocketKey {
            proto: Proto::Udp,
            src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 250, 2)),
            src_port: 55222,
            dst_ip: echo_addr.ip(),
            dst_port: echo_addr.port(),
        };
        let binding = NicBinding {
            if_index: 1,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };

        let small_payload = b"HELLO-UDP";
        if let Err(e) = nat
            .forward_datagram(
                key,
                pid,
                nic,
                RoutePolicy::Auto,
                binding,
                small_payload,
                Some(egress_tx.clone()),
            )
            .await
        {
            panic!("forward_datagram small failed: {e}");
        }

        let mut received_small = None;
        for _ in 0..100 {
            if let Ok(pkt) = egress_rx.try_recv() {
                received_small = Some(pkt);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let Some(reply_pkt) = received_small else {
            panic!("expected UDP echo reply packet");
        };
        let expected_rx_bytes = (20 + 8 + small_payload.len()) as u64;
        assert_eq!(reply_pkt.len() as u64, expected_rx_bytes);
        assert_eq!(shaper.nic_stats(nic).rx_bytes, expected_rx_bytes);
        assert_eq!(shaper.pid_stats(pid).rx_bytes, expected_rx_bytes);
        assert_eq!(shaper.nic_stats(nic).tx_bytes, 0);
        assert_eq!(hook_bytes.load(Ordering::Relaxed), expected_rx_bytes);

        // Configure a low RX limit whose bucket burst ceiling is 1500 bytes, then trigger a 1528-byte reply.
        shaper.set_nic_limits_bps(nic, 2_000, 0);
        let oversized_payload = vec![b'U'; 1500];
        if let Err(e) = nat
            .forward_datagram(
                key,
                pid,
                nic,
                RoutePolicy::Auto,
                binding,
                &oversized_payload,
                Some(egress_tx),
            )
            .await
        {
            panic!("forward_datagram oversized failed: {e}");
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            egress_rx.try_recv().is_err(),
            "throttled UDP reply must be dropped before Wintun egress"
        );
        let nic_st = shaper.nic_stats(nic);
        assert_eq!(nic_st.rx_bytes, expected_rx_bytes);
        assert!(nic_st.rx_dropped >= (20 + 8 + oversized_payload.len()) as u64);

        let _ = tokio::time::timeout(Duration::from_secs(1), echo_task).await;
    }

    #[test]
    fn is_immediate_nic_dead_io_error_distinguishes_local_dead_from_remote_refused() {
        assert!(is_immediate_nic_dead_io_error(&std::io::Error::from(
            ErrorKind::AddrNotAvailable
        )));
        for code in [10049, 10050, 10051, 10064, 10065] {
            assert!(
                is_immediate_nic_dead_io_error(&std::io::Error::from_raw_os_error(code)),
                "WSA error {code} must classify as immediate dead NIC"
            );
        }
        assert!(!is_immediate_nic_dead_io_error(&std::io::Error::from(
            ErrorKind::ConnectionRefused
        )));
        assert!(!is_immediate_nic_dead_io_error(&std::io::Error::from(
            ErrorKind::TimedOut
        )));
    }

    #[tokio::test]
    async fn tcp_flow_transparently_falls_back_on_dead_primary_binding_without_rst() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("loopback bind failed: {e}"));
        let srv_port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("local_addr failed: {e}"))
            .port();

        let srv_task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf).await {
                if n > 0 {
                    let mut reply = b"PONG:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = stream.write_all(&reply).await;
                    let _ = stream.shutdown().await;
                }
            }
        });

        let health = Arc::new(EgressHealthTracker::new());
        let notify = Arc::new(Notify::new());
        let mut stack = TcpStackEngine::new_with_health(1500, Arc::clone(&health))
            .with_egress_fail_notify(Arc::clone(&notify));

        let src = Ipv4Addr::new(100, 64, 250, 2);
        let dst = Ipv4Addr::new(127, 0, 0, 1);
        let primary_nic = NicId(1);
        let standby_nic = NicId(2);
        let dead_primary_binding = NicBinding {
            if_index: 0, // triggers immediate InvalidIfIndex local bind failure
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let live_standby_binding = NicBinding {
            if_index: 1,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let key = SocketKey {
            proto: Proto::Tcp,
            src_ip: IpAddr::V4(src),
            src_port: 52345,
            dst_ip: IpAddr::V4(dst),
            dst_port: srv_port,
        };

        let syn = build_ipv4_tcp_syn(src, 52345, dst, srv_port);
        stack.handle_tcp_packet_with_fallback(
            syn,
            key,
            777,
            primary_nic,
            RoutePolicy::Auto,
            dead_primary_binding,
            Some((standby_nic, live_standby_binding)),
        );
        let Some(synack) = stack.pop_egress_packet() else {
            panic!("expected SYN-ACK packet from smoltcp");
        };
        let ihl = ((synack[0] & 0x0F) as usize) * 4;
        let srv_seq = u32::from_be_bytes([
            synack[ihl + 4],
            synack[ihl + 5],
            synack[ihl + 6],
            synack[ihl + 7],
        ]);

        let data_pkt = build_ipv4_tcp_segment(
            src,
            52345,
            dst,
            srv_port,
            1001,
            srv_seq.wrapping_add(1),
            0x18,
            b"PING",
        );
        stack.handle_tcp_packet_with_fallback(
            data_pkt,
            key,
            777,
            primary_nic,
            RoutePolicy::Auto,
            dead_primary_binding,
            Some((standby_nic, live_standby_binding)),
        );

        let mut received_back = Vec::new();
        let mut saw_rst = false;
        for _ in 0..100 {
            stack.poll_and_relay();
            while let Some(out) = stack.pop_egress_packet() {
                if out.len() >= 40 && out[9] == 6 {
                    let o_ihl = ((out[0] & 0x0F) as usize) * 4;
                    if (out[o_ihl + 13] & 0x04) != 0 {
                        saw_rst = true;
                    }
                    let o_tot = u16::from_be_bytes([out[2], out[3]]) as usize;
                    let o_doff = ((out[o_ihl + 12] >> 4) as usize) * 4;
                    let pay_start = o_ihl + o_doff;
                    if o_tot > pay_start && o_tot <= out.len() {
                        received_back.extend_from_slice(&out[pay_start..o_tot]);
                    }
                }
            }
            if received_back == b"PONG:PING" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        assert!(!saw_rst, "transparent fallback must not emit RST");
        assert_eq!(received_back, b"PONG:PING");
        assert_eq!(stack.active_flow_meta(&key), Some((777, standby_nic)));
        assert!(
            tokio::time::timeout(Duration::from_secs(1), notify.notified())
                .await
                .is_ok(),
            "probe_wakeup Notify must be signaled on dead primary binding"
        );
        assert_eq!(health.take_stalled_nics(1), vec![primary_nic]);

        let _ = tokio::time::timeout(Duration::from_secs(1), srv_task).await;
    }
}
