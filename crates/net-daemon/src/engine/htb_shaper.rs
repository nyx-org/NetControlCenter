//! Hierarchical Token Bucket (HTB) lock-free bandwidth shaper.
//!
//! Enforces per-NIC and per-PID RX/TX rate limits (`0` = unlimited, `200ms` burst window)
//! while maintaining atomic byte counters and sampled throughput (`rx_bps`, `tx_bps`) for telemetry.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use shared_proto::policy::{NicId, NicShaping};

/// Burst window as a denominator of 1 second (`5` => `200 ms`).
const BURST_DIVISOR: u64 = 5;
const MIN_BURST_BYTES: u64 = 1500;
const MILLI_SCALE: u64 = 1000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrafficStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

/// Lock-free atomic token bucket with `1/1000` byte precision and `200 ms` burst capacity.
#[derive(Debug)]
pub struct AtomicTokenBucket {
    rate_bps: AtomicU64,
    tokens_milli: AtomicU64,
    last_refill_ns: AtomicU64,
    total_bytes: AtomicU64,
    dropped_bytes: AtomicU64,
    last_sampled_bytes: AtomicU64,
    last_bps: AtomicU64,
}

impl AtomicTokenBucket {
    pub fn new(rate_bps: u64, now_ns: u64) -> Self {
        let initial_tokens = Self::burst_bytes(rate_bps).saturating_mul(MILLI_SCALE);
        Self {
            rate_bps: AtomicU64::new(rate_bps),
            tokens_milli: AtomicU64::new(initial_tokens),
            last_refill_ns: AtomicU64::new(now_ns),
            total_bytes: AtomicU64::new(0),
            dropped_bytes: AtomicU64::new(0),
            last_sampled_bytes: AtomicU64::new(0),
            last_bps: AtomicU64::new(0),
        }
    }

    pub const fn burst_bytes(rate_bps: u64) -> u64 {
        if rate_bps == 0 {
            return 0;
        }
        let burst = rate_bps / BURST_DIVISOR;
        if burst < MIN_BURST_BYTES {
            MIN_BURST_BYTES
        } else {
            burst
        }
    }

    pub fn set_rate_bps(&self, rate_bps: u64, now_ns: u64) {
        let prev = self.rate_bps.swap(rate_bps, Ordering::AcqRel);
        if prev != rate_bps {
            let cap_milli = Self::burst_bytes(rate_bps).saturating_mul(MILLI_SCALE);
            self.tokens_milli.store(cap_milli, Ordering::Release);
            self.last_refill_ns.store(now_ns, Ordering::Release);
        }
    }

    pub fn rate_bps(&self) -> u64 {
        self.rate_bps.load(Ordering::Acquire)
    }

    fn refill(&self, rate_bps: u64, now_ns: u64) {
        let prev_ns = self.last_refill_ns.load(Ordering::Acquire);
        if now_ns <= prev_ns {
            return;
        }
        if self
            .last_refill_ns
            .compare_exchange(prev_ns, now_ns, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let elapsed_ns = now_ns - prev_ns;
        let added_milli_u128 =
            (elapsed_ns as u128).saturating_mul(rate_bps as u128) / 1_000_000u128;
        let added_milli = u64::try_from(added_milli_u128).unwrap_or(u64::MAX);
        if added_milli == 0 {
            return;
        }

        let cap_milli = Self::burst_bytes(rate_bps).saturating_mul(MILLI_SCALE);
        let mut cur = self.tokens_milli.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(added_milli).min(cap_milli);
            match self.tokens_milli.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Attempts to consume `bytes` tokens at monotonic timestamp `now_ns`.
    pub fn try_consume(&self, bytes: u64, now_ns: u64) -> bool {
        let rate = self.rate_bps.load(Ordering::Acquire);
        if rate == 0 {
            self.total_bytes.fetch_add(bytes, Ordering::Relaxed);
            return true;
        }

        self.refill(rate, now_ns);
        let need_milli = bytes.saturating_mul(MILLI_SCALE);
        let mut cur = self.tokens_milli.load(Ordering::Acquire);
        loop {
            if cur < need_milli {
                self.dropped_bytes.fetch_add(bytes, Ordering::Relaxed);
                return false;
            }
            match self.tokens_milli.compare_exchange_weak(
                cur,
                cur - need_milli,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.total_bytes.fetch_add(bytes, Ordering::Relaxed);
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Updates `last_bps` based on byte delta since the previous `sample_bps` call.
    pub fn sample_bps(&self, elapsed: Duration) -> u64 {
        let total = self.total_bytes.load(Ordering::Relaxed);
        let prev = self.last_sampled_bytes.swap(total, Ordering::Relaxed);
        let delta = total.saturating_sub(prev);
        let secs = elapsed.as_secs_f64().max(0.001);
        let bps = ((delta as f64) / secs).round() as u64;
        self.last_bps.store(bps, Ordering::Relaxed);
        bps
    }

    pub fn reset(&self) {
        self.total_bytes.store(0, Ordering::Relaxed);
        self.dropped_bytes.store(0, Ordering::Relaxed);
        self.last_sampled_bytes.store(0, Ordering::Relaxed);
        self.last_bps.store(0, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.total_bytes.load(Ordering::Relaxed),
            self.last_bps.load(Ordering::Relaxed),
            self.dropped_bytes.load(Ordering::Relaxed),
        )
    }
}

#[derive(Debug)]
struct BidirectionalBucket {
    rx: AtomicTokenBucket,
    tx: AtomicTokenBucket,
}

impl BidirectionalBucket {
    fn new(rx_bps: u64, tx_bps: u64, now_ns: u64) -> Self {
        Self {
            rx: AtomicTokenBucket::new(rx_bps, now_ns),
            tx: AtomicTokenBucket::new(tx_bps, now_ns),
        }
    }

    fn stats(&self) -> TrafficStats {
        let (rx_bytes, rx_bps, rx_dropped) = self.rx.snapshot();
        let (tx_bytes, tx_bps, tx_dropped) = self.tx.snapshot();
        TrafficStats {
            rx_bytes,
            tx_bytes,
            rx_bps,
            tx_bps,
            rx_dropped,
            tx_dropped,
        }
    }
}

/// Hierarchical per-NIC and per-PID token bucket shaper.
pub struct HtbShaper {
    epoch: Instant,
    nic_buckets: DashMap<NicId, Arc<BidirectionalBucket>>,
    pid_buckets: DashMap<u32, Arc<BidirectionalBucket>>,
}

impl Default for HtbShaper {
    fn default() -> Self {
        Self::new()
    }
}

impl HtbShaper {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            nic_buckets: DashMap::new(),
            pid_buckets: DashMap::new(),
        }
    }

    fn now_ns(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn get_or_create_nic(&self, nic: NicId, now_ns: u64) -> Arc<BidirectionalBucket> {
        if let Some(existing) = self.nic_buckets.get(&nic) {
            return Arc::clone(&existing);
        }
        let created = Arc::new(BidirectionalBucket::new(0, 0, now_ns));
        self.nic_buckets.insert(nic, Arc::clone(&created));
        created
    }

    fn get_or_create_pid(&self, pid: u32, now_ns: u64) -> Arc<BidirectionalBucket> {
        if let Some(existing) = self.pid_buckets.get(&pid) {
            return Arc::clone(&existing);
        }
        let created = Arc::new(BidirectionalBucket::new(0, 0, now_ns));
        self.pid_buckets.insert(pid, Arc::clone(&created));
        created
    }

    /// Configures per-NIC shaping rates from `NicShaping` (bytes/sec; `0` = unlimited).
    pub fn set_nic_shaping(&self, nic: NicId, shaping: NicShaping) {
        self.set_nic_limits_bps(nic, shaping.rx.rate_bps, shaping.tx.rate_bps);
    }

    /// Configures per-NIC RX/TX limits in bytes per second (`0` = unlimited) at explicit `now_ns`.
    pub fn set_nic_limits_bps_at(&self, nic: NicId, rx_bps: u64, tx_bps: u64, now_ns: u64) {
        let bucket = self.get_or_create_nic(nic, now_ns);
        bucket.rx.set_rate_bps(rx_bps, now_ns);
        bucket.tx.set_rate_bps(tx_bps, now_ns);
    }

    /// Configures per-NIC RX/TX limits in bytes per second (`0` = unlimited).
    pub fn set_nic_limits_bps(&self, nic: NicId, rx_bps: u64, tx_bps: u64) {
        self.set_nic_limits_bps_at(nic, rx_bps, tx_bps, self.now_ns());
    }

    /// Configures per-PID RX/TX caps in kilobytes per second (`0` = unlimited).
    pub fn set_pid_limits_kbps(&self, pid: u32, rx_kbps: u32, tx_kbps: u32) {
        let now_ns = self.now_ns();
        let bucket = self.get_or_create_pid(pid, now_ns);
        bucket
            .rx
            .set_rate_bps((rx_kbps as u64).saturating_mul(1000), now_ns);
        bucket
            .tx
            .set_rate_bps((tx_kbps as u64).saturating_mul(1000), now_ns);
    }

    /// Admits an inbound (`rx`) packet of `bytes` through PID and NIC limits at explicit timestamp `now_ns`.
    pub fn admit_rx_at(&self, nic: NicId, pid: Option<u32>, bytes: u64, now_ns: u64) -> bool {
        if let Some(p) = pid {
            let pb = self.get_or_create_pid(p, now_ns);
            if !pb.rx.try_consume(bytes, now_ns) {
                return false;
            }
        }
        let nb = self.get_or_create_nic(nic, now_ns);
        nb.rx.try_consume(bytes, now_ns)
    }

    /// Admits an outbound (`tx`) packet of `bytes` through PID and NIC limits at explicit timestamp `now_ns`.
    pub fn admit_tx_at(&self, nic: NicId, pid: Option<u32>, bytes: u64, now_ns: u64) -> bool {
        if let Some(p) = pid {
            let pb = self.get_or_create_pid(p, now_ns);
            if !pb.tx.try_consume(bytes, now_ns) {
                return false;
            }
        }
        let nb = self.get_or_create_nic(nic, now_ns);
        nb.tx.try_consume(bytes, now_ns)
    }

    pub fn admit_rx(&self, nic: NicId, pid: Option<u32>, bytes: u64) -> bool {
        self.admit_rx_at(nic, pid, bytes, self.now_ns())
    }

    pub fn admit_tx(&self, nic: NicId, pid: Option<u32>, bytes: u64) -> bool {
        self.admit_tx_at(nic, pid, bytes, self.now_ns())
    }

    /// Samples throughput (`rx_bps`, `tx_bps`) over `elapsed` for all tracked NICs and PIDs.
    pub fn sample_rates(&self, elapsed: Duration) {
        for entry in &self.nic_buckets {
            let _ = entry.value().rx.sample_bps(elapsed);
            let _ = entry.value().tx.sample_bps(elapsed);
        }
        for entry in &self.pid_buckets {
            let _ = entry.value().rx.sample_bps(elapsed);
            let _ = entry.value().tx.sample_bps(elapsed);
        }
    }

    pub fn nic_stats(&self, nic: NicId) -> TrafficStats {
        self.nic_buckets
            .get(&nic)
            .map(|b| b.stats())
            .unwrap_or_default()
    }

    pub fn pid_stats(&self, pid: u32) -> TrafficStats {
        self.pid_buckets
            .get(&pid)
            .map(|b| b.stats())
            .unwrap_or_default()
    }

    pub fn reset_nic(&self, nic: NicId) {
        if let Some(b) = self.nic_buckets.get(&nic) {
            b.rx.reset();
            b.tx.reset();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_bucket_admits_all_traffic_and_samples_rate() {
        let shaper = HtbShaper::new();
        let nic = NicId(1);
        shaper.set_nic_limits_bps(nic, 0, 0);
        shaper.set_pid_limits_kbps(42, 0, 0);

        for _ in 0..10 {
            assert!(shaper.admit_tx_at(nic, Some(42), 65_536, 1_000));
            assert!(shaper.admit_rx_at(nic, Some(42), 65_536, 1_000));
        }
        shaper.sample_rates(Duration::from_secs(1));
        let st = shaper.nic_stats(nic);
        assert_eq!(st.tx_bytes, 655_360);
        assert_eq!(st.rx_bytes, 655_360);
        assert_eq!(st.tx_bps, 655_360);
        assert_eq!(st.rx_bps, 655_360);
    }

    #[test]
    fn enforces_200ms_burst_throttle_and_refills_over_time() {
        let shaper = HtbShaper::new();
        let nic = NicId(2);
        // 100 KB/s => 200ms burst = 20 KB
        shaper.set_nic_limits_bps_at(nic, 100_000, 100_000, 0);
        assert_eq!(AtomicTokenBucket::burst_bytes(100_000), 20_000);

        // Drain full 20 KB burst at t=0
        assert!(shaper.admit_tx_at(nic, None, 20_000, 0));
        // Next packet at t=0 must be throttled
        assert!(!shaper.admit_tx_at(nic, None, 1_500, 0));

        // Advance 100 ms => refills 10 KB
        assert!(shaper.admit_tx_at(nic, None, 10_000, 100_000_000));
        assert!(!shaper.admit_tx_at(nic, None, 1_500, 100_000_000));

        let st = shaper.nic_stats(nic);
        assert_eq!(st.tx_bytes, 30_000);
        assert_eq!(st.tx_dropped, 3_000);
    }

    #[test]
    fn hierarchical_pid_cap_throttles_even_when_nic_is_unlimited() {
        let shaper = HtbShaper::new();
        let nic = NicId(3);
        shaper.set_nic_limits_bps(nic, 0, 0);
        // 50 KB/s => 200ms burst = 10 KB
        shaper.set_pid_limits_kbps(777, 50, 50);

        assert!(shaper.admit_rx_at(nic, Some(777), 10_000, 0));
        assert!(!shaper.admit_rx_at(nic, Some(777), 1_500, 0));
        // Different PID on same NIC remains unaffected.
        assert!(shaper.admit_rx_at(nic, Some(888), 10_000, 0));
    }
}
