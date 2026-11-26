//! Dual-hop NIC health prober (Gateway IPv4 + WAN target) & on-demand Anti-Bufferbloat diagnostics.
//!
//! Computes RFC 3550 EWMA jitter (`J_i = J_{i-1} + (|D_i| - J_{i-1}) / 16`) and rolling packet loss
//! over interface-bound sockets (`egress::binder`) so probes test the real physical interface.

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use shared_proto::inspector::{ProbeKind, ProbeResult};
use shared_proto::policy::NicId;
use tokio::io::AsyncWriteExt;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex, ICMP_ECHO_REPLY, IP_SUCCESS,
};

use crate::egress::binder::{bind_tcp_socket, NicBinding};

const LOSS_WINDOW: usize = 20;
const RTT_SPIKE_WINDOW: usize = 4;

struct IcmpHandleGuard(HANDLE);

impl Drop for IcmpHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was opened via `IcmpCreateFile` and is closed once on drop.
            unsafe {
                let _ = IcmpCloseHandle(self.0);
            }
        }
    }
}

async fn probe_icmp_rtt(source_ip: Ipv4Addr, target_ip: Ipv4Addr, timeout: Duration) -> Option<f32> {
    tokio::task::spawn_blocking(move || {
        // SAFETY: opens a transient IPv4 ICMP client handle closed by `IcmpHandleGuard`.
        let handle = unsafe { IcmpCreateFile() }.ok()?;
        let _guard = IcmpHandleGuard(handle);

        let req_data = *b"NCCPROBE";
        let mut reply_buf =
            vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + req_data.len() + 64];
        let src_addr = u32::from_ne_bytes(source_ip.octets());
        let dst_addr = u32::from_ne_bytes(target_ip.octets());
        let timeout_ms = timeout.as_millis().clamp(50, u32::MAX as u128) as u32;

        let start = Instant::now();
        // SAFETY: `req_data` and `reply_buf` live across `IcmpSendEcho2Ex` with valid byte lengths.
        let count = unsafe {
            IcmpSendEcho2Ex(
                handle,
                None,
                None,
                None,
                src_addr,
                dst_addr,
                req_data.as_ptr().cast(),
                req_data.len() as u16,
                None,
                reply_buf.as_mut_ptr().cast(),
                reply_buf.len() as u32,
                timeout_ms,
            )
        };
        if count == 0 {
            return None;
        }
        // SAFETY: `reply_buf` is >= `size_of::<ICMP_ECHO_REPLY>()` and `count > 0` initialized its prefix.
        let reply = unsafe { &*(reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
        if reply.Status == IP_SUCCESS {
            Some((start.elapsed().as_secs_f32() * 1000.0).max(0.1))
        } else {
            None
        }
    })
    .await
    .ok()
    .flatten()
}

/// Live per-NIC dual-hop health telemetry.
#[derive(Debug, Clone)]
pub struct NicHealthMetrics {
    pub nic: NicId,
    pub gateway_rtt_ms: Option<f32>,
    pub wan_rtt_ms: Option<f32>,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub consecutive_fails: u8,
    pub consecutive_successes: u8,
    pub up: bool,
    prev_wan_rtt_ms: Option<f32>,
    history: VecDeque<bool>,
    wan_rtt_window: VecDeque<f32>,
}

impl NicHealthMetrics {
    pub fn new(nic: NicId) -> Self {
        Self {
            nic,
            gateway_rtt_ms: None,
            wan_rtt_ms: None,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            consecutive_fails: 0,
            consecutive_successes: 0,
            up: true,
            prev_wan_rtt_ms: None,
            history: VecDeque::with_capacity(LOSS_WINDOW),
            wan_rtt_window: VecDeque::with_capacity(RTT_SPIKE_WINDOW),
        }
    }

    /// Number of probe samples currently accumulated in the rolling loss window.
    pub fn sample_count(&self) -> usize {
        self.history.len()
    }

    /// Returns `true` only when at least `required_consecutive` consecutive recent WAN RTT
    /// samples all exceeded `max_rtt_ms`.
    pub fn sustained_high_rtt(&self, max_rtt_ms: f32, required_consecutive: usize) -> bool {
        if required_consecutive == 0 || self.wan_rtt_window.len() < required_consecutive {
            return false;
        }
        self.wan_rtt_window
            .iter()
            .rev()
            .take(required_consecutive)
            .all(|&rtt| rtt > max_rtt_ms)
    }

    /// Updates metrics with one dual-hop probe outcome (`gateway_rtt_ms`, `wan_rtt_ms`).
    pub fn record_sample(&mut self, gateway_rtt_ms: Option<f32>, wan_rtt_ms: Option<f32>) {
        self.gateway_rtt_ms = gateway_rtt_ms;
        let success = wan_rtt_ms.is_some();

        if !self.up && success {
            self.history.clear();
        } else if self.history.len() == LOSS_WINDOW {
            self.history.pop_front();
        }
        self.history.push_back(success);

        let lost = self.history.iter().filter(|&&ok| !ok).count();
        self.loss_pct = (lost as f32 / self.history.len().max(1) as f32) * 100.0;

        if let Some(rtt) = wan_rtt_ms {
            if let Some(prev) = self.prev_wan_rtt_ms {
                let d = (rtt - prev).abs();
                // RFC 3550 Section 6.4.1 smoothed interarrival jitter.
                self.jitter_ms += (d - self.jitter_ms) / 16.0;
            }
            if self.wan_rtt_window.len() == RTT_SPIKE_WINDOW {
                self.wan_rtt_window.pop_front();
            }
            self.wan_rtt_window.push_back(rtt);
            self.prev_wan_rtt_ms = Some(rtt);
            self.wan_rtt_ms = Some(rtt);
            self.consecutive_fails = 0;
            self.consecutive_successes = self.consecutive_successes.saturating_add(1);
            self.up = true;
        } else {
            self.wan_rtt_window.clear();
            self.wan_rtt_ms = None;
            self.consecutive_successes = 0;
            self.consecutive_fails = self.consecutive_fails.saturating_add(1);
            if self.consecutive_fails >= 2 {
                self.up = false;
            }
        }
    }

    /// Immediately marks this interface down when the kernel reports it offline or without a live IPv4 binding.
    pub fn mark_interface_down(&mut self) {
        self.gateway_rtt_ms = None;
        self.wan_rtt_ms = None;
        self.wan_rtt_window.clear();
        self.consecutive_successes = 0;
        self.consecutive_fails = self.consecutive_fails.max(3);
        self.up = false;

        if self.history.len() == LOSS_WINDOW {
            self.history.pop_front();
        }
        self.history.push_back(false);
        let lost = self.history.iter().filter(|&&ok| !ok).count();
        self.loss_pct = (lost as f32 / self.history.len().max(1) as f32) * 100.0;
    }
}

/// Computes `A+`..`F` grade label for a bufferbloat latency delta (`loaded_p95 - idle_p95`).
pub fn detailed_bloat_grade(bloat_ms: f32) -> &'static str {
    if bloat_ms < 2.0 {
        "A+"
    } else if bloat_ms < 5.0 {
        "A"
    } else if bloat_ms < 30.0 {
        "B"
    } else if bloat_ms < 60.0 {
        "C"
    } else if bloat_ms < 200.0 {
        "D"
    } else {
        "F"
    }
}

/// Computes `(min, avg, p95, max, jitter)` across a slice of positive RTT millisecond samples.
pub fn summarize_rtts(samples: &[f32]) -> (f32, f32, f32, f32, f32) {
    if samples.is_empty() {
        return (0.0, 0.0, 0.0, 0.0, 0.0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f32::total_cmp);
    let min_ms = sorted[0];
    let max_ms = sorted[sorted.len() - 1];
    let sum: f32 = sorted.iter().sum();
    let avg_ms = sum / sorted.len() as f32;
    let p95_idx = ((sorted.len() as f32 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    let p95_ms = sorted[p95_idx];

    let mut jitter = 0.0f32;
    for w in samples.windows(2) {
        let d = (w[1] - w[0]).abs();
        jitter += (d - jitter) / 16.0;
    }
    (min_ms, avg_ms, p95_ms, max_ms, jitter)
}

/// Parses a target string (`"1.1.1.1"` or `"1.1.1.1:443"`) into a `SocketAddr` defaulting to port `default_port`.
pub fn parse_probe_target(raw: &str, default_port: u16) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(sa);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    None
}

async fn probe_tcp_rtt(binding: NicBinding, target: SocketAddr, timeout: Duration) -> Option<f32> {
    let sock = bind_tcp_socket(&binding).ok()?;
    let start = Instant::now();
    match tokio::time::timeout(timeout, sock.connect(target)).await {
        Ok(Ok(_stream)) => Some(start.elapsed().as_secs_f32() * 1000.0),
        Ok(Err(err)) if err.kind() == ErrorKind::ConnectionRefused => {
            // An immediate TCP RST from the target proves host reachability and gives exact RTT.
            Some(start.elapsed().as_secs_f32() * 1000.0)
        }
        _ => None,
    }
}

/// Interface-bound dual-hop health monitor.
#[derive(Default)]
pub struct DualHopProber {
    metrics: DashMap<NicId, NicHealthMetrics>,
}

impl DualHopProber {
    pub fn new() -> Self {
        Self {
            metrics: DashMap::new(),
        }
    }

    pub fn record_probe_sample(
        &self,
        nic: NicId,
        gateway_rtt_ms: Option<f32>,
        wan_rtt_ms: Option<f32>,
    ) {
        let mut entry = self
            .metrics
            .entry(nic)
            .or_insert_with(|| NicHealthMetrics::new(nic));
        entry.record_sample(gateway_rtt_ms, wan_rtt_ms);
    }

    /// Immediately marks `nic` down after kernel-level disconnect or missing IPv4 binding detection.
    pub fn mark_interface_down(&self, nic: NicId) {
        let mut entry = self
            .metrics
            .entry(nic)
            .or_insert_with(|| NicHealthMetrics::new(nic));
        entry.mark_interface_down();
    }

    pub fn snapshot(&self) -> std::collections::HashMap<NicId, NicHealthMetrics> {
        self.metrics
            .iter()
            .map(|e| (*e.key(), e.value().clone()))
            .collect()
    }

    pub fn get(&self, nic: NicId) -> Option<NicHealthMetrics> {
        self.metrics.get(&nic).map(|e| e.value().clone())
    }

    /// Probes Gateway IPv4 + configured WAN target once via interface-bound sockets.
    pub async fn probe_nic_once(
        &self,
        nic: NicId,
        binding: NicBinding,
        gateway_ipv4: Option<Ipv4Addr>,
        wan_target: &str,
        timeout: Duration,
    ) {
        let gw_fut = async {
            match gateway_ipv4 {
                Some(gw) => {
                    if let IpAddr::V4(src_v4) = binding.local_ip {
                        if let Some(icmp_rtt) = probe_icmp_rtt(src_v4, gw, timeout).await {
                            return Some(icmp_rtt);
                        }
                    }
                    probe_tcp_rtt(binding, SocketAddr::new(IpAddr::V4(gw), 80), timeout).await
                }
                None => None,
            }
        };
        let wan_addr = parse_probe_target(wan_target, 443)
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443));
        let wan_fut = probe_tcp_rtt(binding, wan_addr, timeout);

        let (gw_rtt, wan_rtt) = tokio::join!(gw_fut, wan_fut);
        self.record_probe_sample(nic, gw_rtt, wan_rtt);
    }

    /// Executes an on-demand Latency/Jitter or Anti-Bufferbloat diagnostic run for `Request::RunProbe`.
    pub async fn run_diagnostics(
        nic: NicId,
        kind: ProbeKind,
        binding: Option<NicBinding>,
        wan_target: &str,
    ) -> ProbeResult {
        let target = parse_probe_target(wan_target, 443)
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443));
        let timeout = Duration::from_millis(800);
        let sample_count: u32 = 8;

        let Some(b) = binding else {
            return ProbeResult {
                nic,
                kind,
                samples: 0,
                min_ms: 0.0,
                avg_ms: 0.0,
                p95_ms: 0.0,
                max_ms: 0.0,
                jitter_ms: 0.0,
                loss_pct: 100.0,
                bloat_ms: matches!(kind, ProbeKind::Bufferbloat).then_some(0.0),
            };
        };

        let mut idle_rtts = Vec::with_capacity(sample_count as usize);
        for _ in 0..sample_count {
            if let Some(rtt) = probe_tcp_rtt(b, target, timeout).await {
                idle_rtts.push(rtt);
            }
        }
        let loss_pct = ((sample_count as usize - idle_rtts.len()) as f32 / sample_count as f32) * 100.0;
        let (min_ms, avg_ms, p95_ms, max_ms, jitter_ms) = summarize_rtts(&idle_rtts);

        let bloat_ms = if kind == ProbeKind::Bufferbloat {
            // Generate parallel load burst over bound TCP sockets while measuring loaded RTTs.
            let load_handle = tokio::spawn(async move {
                for _ in 0..4 {
                    if let Ok(sock) = bind_tcp_socket(&b) {
                        if let Ok(Ok(mut stream)) =
                            tokio::time::timeout(Duration::from_millis(400), sock.connect(target))
                                .await
                        {
                            let _ = stream.write_all(&[0u8; 512]).await;
                        }
                    }
                }
            });
            let mut loaded_rtts = Vec::with_capacity(4);
            for _ in 0..4 {
                if let Some(rtt) = probe_tcp_rtt(b, target, timeout).await {
                    loaded_rtts.push(rtt);
                }
            }
            let _ = load_handle.await;
            let (_, _, loaded_p95, _, _) = summarize_rtts(&loaded_rtts);
            Some((loaded_p95 - p95_ms).max(0.0))
        } else {
            None
        };

        ProbeResult {
            nic,
            kind,
            samples: sample_count,
            min_ms,
            avg_ms,
            p95_ms,
            max_ms,
            jitter_ms,
            loss_pct,
            bloat_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3550_jitter_and_rolling_loss_track_samples() {
        let mut m = NicHealthMetrics::new(NicId(1));
        m.record_sample(Some(2.0), Some(10.0));
        m.record_sample(Some(2.0), Some(26.0)); // |26 - 10| = 16 -> J = 16 / 16 = 1.0
        assert!((m.jitter_ms - 1.0).abs() < 0.001);
        assert_eq!(m.loss_pct, 0.0);
        assert_eq!(m.consecutive_successes, 2);
        assert!(m.up);

        m.record_sample(Some(2.0), None);
        assert_eq!(m.consecutive_fails, 1);
        assert_eq!(m.consecutive_successes, 0);
        assert!(m.up); // threshold is 2 consecutive fails
        m.record_sample(Some(2.0), None);
        assert!(!m.up);
        assert_eq!(m.consecutive_fails, 2);
        assert!((m.loss_pct - 50.0).abs() < 0.01); // 2/4 failed
    }

    #[test]
    fn p95_summary_and_bloat_grading_work() {
        let samples = [10.0, 12.0, 11.0, 14.0, 15.0, 20.0, 13.0, 12.5, 11.5, 50.0];
        let (min, avg, p95, max, jitter) = summarize_rtts(&samples);
        assert_eq!(min, 10.0);
        assert_eq!(max, 50.0);
        assert_eq!(p95, 50.0);
        assert!(avg > 15.0 && avg < 18.0);
        assert!(jitter > 0.0);

        assert_eq!(detailed_bloat_grade(1.2), "A+");
        assert_eq!(detailed_bloat_grade(4.5), "A");
        assert_eq!(detailed_bloat_grade(20.0), "B");
        assert_eq!(detailed_bloat_grade(45.0), "C");
        assert_eq!(detailed_bloat_grade(120.0), "D");
        assert_eq!(detailed_bloat_grade(250.0), "F");
    }

    #[test]
    fn probe_target_parser_handles_ip_and_ip_port() {
        assert_eq!(
            parse_probe_target("1.1.1.1", 443),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443))
        );
        assert_eq!(
            parse_probe_target("8.8.8.8:53", 443),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53))
        );
        assert_eq!(parse_probe_target("   ", 443), None);
    }

    #[test]
    fn mark_interface_down_immediately_marks_nic_down_without_affecting_single_hiccup_tolerance() {
        let prober = DualHopProber::new();
        let wifi = NicId(14);

        prober.record_probe_sample(wifi, Some(2.0), Some(15.0));
        // A single WAN probe hiccup must keep `up == true` to prevent flapping.
        prober.record_probe_sample(wifi, Some(2.0), None);
        let Some(after_hiccup) = prober.get(wifi) else {
            panic!("expected health entry after sample");
        };
        assert!(after_hiccup.up);
        assert_eq!(after_hiccup.consecutive_fails, 1);

        // Kernel/binding disconnect immediately marks `up == false` and >= 3 consecutive fails.
        prober.mark_interface_down(wifi);
        let Some(after_down) = prober.get(wifi) else {
            panic!("expected health entry after mark_interface_down");
        };
        assert!(!after_down.up);
        assert!(after_down.consecutive_fails >= 3);
        assert_eq!(after_down.consecutive_successes, 0);
        assert!(after_down.gateway_rtt_ms.is_none());
        assert!(after_down.wan_rtt_ms.is_none());
        assert!(after_down.loss_pct > 50.0);
    }
}
