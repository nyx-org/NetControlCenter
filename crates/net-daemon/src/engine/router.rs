//! 4-Mode Multi-WAN Decision & Failover Engine.
//!
//! Supports:
//! 1. `FailoverRecover`: priority rank failover, optional `TCP RST` flush, recovery cooldown & switchback.
//! 2. `WeightedLoadBalance`: `StickyIpHash`, `WeightedRoundRobin`, and `LeastUtilized`.
//! 3. `CostLatencySmart`: lowest-RTT unmetered link preference while excluding metered links for `AutoEco`.
//! 4. `BandwidthSpillover`: EWMA utilization (`alpha = 0.25`), sticky flow admission, and `2.0s` minimum hold window.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use shared_proto::policy::{
    EngineRoutingMode, LoadBalanceStrategy, MultiWanConfig, NicId, NicPolicy, NicRole, PolicySet,
    Steer as RoutePolicy,
};
use shared_proto::telemetry::{NicSteeringRole, SparklineMarker};

use crate::probe::health::NicHealthMetrics;

const EWMA_ALPHA: f32 = 0.25;
const SPILLOVER_HOLD_WINDOW: Duration = Duration::from_secs(2);
const STICKY_TTL: Duration = Duration::from_secs(120);
pub const RECOVERY_MIN_CONSECUTIVE_HEALTHY: u8 = 3;
pub const MIN_RECOVERY_HOLD_SECS: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteerDecision {
    Route(NicId),
    Bypass(Option<NicId>),
    Drop,
}

#[derive(Debug, Default, Clone)]
pub struct RouterHealthEvents {
    pub active_primary: Option<NicId>,
    pub active_primary_changed: bool,
    pub failed_nics_to_rst: Vec<NicId>,
    pub markers: Vec<SparklineMarker>,
}

/// Multi-WAN decision engine evaluating policy, health, and link utilization.
pub struct MultiWanRouter {
    active_primary: Option<NicId>,
    recovery_candidate_since: Option<(NicId, Instant)>,
    wrr_cursor: AtomicU64,
    spillover_ewma: HashMap<NicId, f32>,
    spillover_engaged: bool,
    spillover_last_flip: Option<Instant>,
    sticky_flows: DashMap<u64, (NicId, Instant)>,
}

impl Default for MultiWanRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiWanRouter {
    pub fn new() -> Self {
        Self {
            active_primary: None,
            recovery_candidate_since: None,
            wrr_cursor: AtomicU64::new(0),
            spillover_ewma: HashMap::new(),
            spillover_engaged: false,
            spillover_last_flip: None,
            sticky_flows: DashMap::new(),
        }
    }

    pub fn active_primary(&self) -> Option<NicId> {
        self.active_primary
    }

    pub fn is_spillover_engaged(&self) -> bool {
        self.spillover_engaged
    }

    pub fn spillover_ewma_for(&self, nic: NicId) -> f32 {
        self.spillover_ewma.get(&nic).copied().unwrap_or(0.0)
    }

    pub fn clear_sticky_flows(&self) {
        self.sticky_flows.clear();
    }

    fn is_nic_healthy(nic: &NicPolicy, health: &HashMap<NicId, NicHealthMetrics>, cfg: &MultiWanConfig) -> bool {
        if !nic.enabled || nic.role == NicRole::Disabled {
            return false;
        }
        let Some(m) = health.get(&nic.id) else {
            return true;
        };
        let fail_threshold = cfg.failover_consecutive_fails.max(2);
        if !m.up || m.consecutive_fails >= fail_threshold {
            return false;
        }
        if m.sample_count() >= 10
            && m.loss_pct > cfg.failover_max_loss_pct as f32
            && m.consecutive_fails >= 2
        {
            return false;
        }
        if m.sustained_high_rtt(cfg.failover_max_rtt_ms as f32, fail_threshold.min(3) as usize) {
            return false;
        }
        true
    }

    fn is_nic_recoverable(nic: &NicPolicy, health: &HashMap<NicId, NicHealthMetrics>, cfg: &MultiWanConfig) -> bool {
        if !Self::is_nic_healthy(nic, health, cfg) {
            return false;
        }
        let Some(m) = health.get(&nic.id) else {
            return true;
        };
        m.consecutive_successes >= RECOVERY_MIN_CONSECUTIVE_HEALTHY
            && m.gateway_rtt_ms.is_some()
            && m.wan_rtt_ms
                .is_some_and(|rtt| rtt <= cfg.recovery_max_rtt_ms as f32)
    }

    fn ordered_enabled_nics(policy: &PolicySet) -> Vec<&NicPolicy> {
        let mut nics: Vec<&NicPolicy> = policy
            .nics
            .iter()
            .filter(|n| n.enabled && n.role != NicRole::Disabled)
            .collect();
        nics.sort_by_key(|n| (n.priority_rank, n.id.0));
        nics
    }

    fn candidate_nics<'a>(
        policy: &'a PolicySet,
        health: &HashMap<NicId, NicHealthMetrics>,
        allow_metered: bool,
        include_spillover_role: bool,
    ) -> Vec<&'a NicPolicy> {
        let mut out: Vec<&NicPolicy> = Self::ordered_enabled_nics(policy)
            .into_iter()
            .filter(|n| {
                (allow_metered || !n.is_metered)
                    && (include_spillover_role || n.role != NicRole::Spillover)
                    && Self::is_nic_healthy(n, health, &policy.multi_wan)
            })
            .collect();
        if out.is_empty() && !include_spillover_role {
            out = Self::ordered_enabled_nics(policy)
                .into_iter()
                .filter(|n| (allow_metered || !n.is_metered) && Self::is_nic_healthy(n, health, &policy.multi_wan))
                .collect();
        }
        out
    }

    /// Evaluates failover, recovery cooldown, and preemptive switchback state transitions.
    pub fn evaluate_health(
        &mut self,
        policy: &PolicySet,
        health: &HashMap<NicId, NicHealthMetrics>,
        now: Instant,
        unix_ms: u64,
    ) -> RouterHealthEvents {
        let mut events = RouterHealthEvents::default();
        let ordered = Self::ordered_enabled_nics(policy);
        let Some(highest_prio) = ordered.first().copied() else {
            self.active_primary = None;
            return events;
        };

        let healthy: Vec<&NicPolicy> = ordered
            .iter()
            .copied()
            .filter(|n| Self::is_nic_healthy(n, health, &policy.multi_wan))
            .collect();

        let current = self
            .active_primary
            .and_then(|id| ordered.iter().copied().find(|n| n.id == id));

        let current_healthy = current
            .is_some_and(|n| Self::is_nic_healthy(n, health, &policy.multi_wan));

        if current.is_none() || !current_healthy {
            if let Some(prev) = current {
                if policy.multi_wan.flush_tcp_rst_on_failover {
                    events.failed_nics_to_rst.push(prev.id);
                }
            }
            let prev_active = self.active_primary;
            let next = healthy.first().copied().map(|n| n.id);
            if let (Some(prev), Some(next_id)) = (current, next) {
                if prev.id != next_id {
                    let next_name = healthy
                        .first()
                        .map(|n| n.name.as_str())
                        .unwrap_or("Backup");
                    events.markers.push(SparklineMarker {
                        unix_ms,
                        recovery: false,
                        label: format!("FAILOVER: {} -> {}", prev.name, next_name),
                    });
                }
            }
            self.active_primary = next;
            self.recovery_candidate_since = None;
            if prev_active != next {
                events.active_primary_changed = true;
                self.sticky_flows.clear();
            }
            events.active_primary = self.active_primary;
            return events;
        }

        // Check preemptive recovery back to highest-priority NIC.
        if let Some(cur) = current {
            if cur.id != highest_prio.id
                && policy.multi_wan.auto_recover_enabled
                && policy.multi_wan.preemptive_switchback
                && Self::is_nic_recoverable(highest_prio, health, &policy.multi_wan)
            {
                let cooldown = Duration::from_secs(
                    (policy.multi_wan.recovery_cooldown_secs as u64).max(MIN_RECOVERY_HOLD_SECS),
                );
                match self.recovery_candidate_since {
                    Some((cand_id, since)) if cand_id == highest_prio.id => {
                        if now.saturating_duration_since(since) >= cooldown {
                            self.active_primary = Some(highest_prio.id);
                            self.recovery_candidate_since = None;
                            events.active_primary_changed = true;
                            self.sticky_flows.clear();
                            if policy.multi_wan.flush_tcp_rst_on_failover {
                                events.failed_nics_to_rst.push(cur.id);
                            }
                            events.markers.push(SparklineMarker {
                                unix_ms,
                                recovery: true,
                                label: format!("RECOVERED: {}", highest_prio.name),
                            });
                        }
                    }
                    _ => {
                        self.recovery_candidate_since = Some((highest_prio.id, now));
                    }
                }
            } else {
                self.recovery_candidate_since = None;
            }
        }

        events.active_primary = self.active_primary;
        events
    }

    /// Updates EWMA utilization (`alpha = 0.25`) for `BandwidthSpillover` with a 2.0s hold window.
    pub fn update_spillover_utilization(
        &mut self,
        nic: NicId,
        utilization_pct: f32,
        cfg: &MultiWanConfig,
        now: Instant,
    ) {
        let clamped = utilization_pct.clamp(0.0, 100.0);
        let prev = self.spillover_ewma.get(&nic).copied().unwrap_or(clamped);
        let next = EWMA_ALPHA * clamped + (1.0 - EWMA_ALPHA) * prev;
        self.spillover_ewma.insert(nic, next);

        if Some(nic) != self.active_primary {
            return;
        }

        let hold_elapsed = self
            .spillover_last_flip
            .map_or(true, |t| now.saturating_duration_since(t) >= SPILLOVER_HOLD_WINDOW);
        if !hold_elapsed {
            return;
        }

        if !self.spillover_engaged && next >= cfg.spillover_trigger_pct as f32 {
            self.spillover_engaged = true;
            self.spillover_last_flip = Some(now);
        } else if self.spillover_engaged && next <= cfg.spillover_release_pct as f32 {
            self.spillover_engaged = false;
            self.spillover_last_flip = Some(now);
        }
    }

    /// Computes steering role badges for live `TelemetryTick` reporting.
    pub fn steering_role_for(
        &self,
        policy: &PolicySet,
        nic: &NicPolicy,
        health: &HashMap<NicId, NicHealthMetrics>,
        now: Instant,
    ) -> NicSteeringRole {
        if !nic.enabled || nic.role == NicRole::Disabled {
            return NicSteeringRole::Offline;
        }
        if !Self::is_nic_healthy(nic, health, &policy.multi_wan) {
            return if health.get(&nic.id).is_some_and(|m| !m.up) {
                NicSteeringRole::Offline
            } else {
                NicSteeringRole::Degraded
            };
        }
        if let Some((cand_id, since)) = self.recovery_candidate_since {
            if cand_id == nic.id {
                let total = policy.multi_wan.recovery_cooldown_secs;
                let elapsed = now.saturating_duration_since(since).as_secs() as u32;
                let rem = total.saturating_sub(elapsed).min(u16::MAX as u32) as u16;
                return NicSteeringRole::Recovering { remaining_secs: rem };
            }
        }

        match policy.routing_mode {
            EngineRoutingMode::WeightedLoadBalance => {
                let total_w: u32 = Self::candidate_nics(policy, health, true, false)
                    .iter()
                    .map(|n| n.lb_weight.max(1) as u32)
                    .sum();
                let share = if total_w > 0 {
                    ((nic.lb_weight.max(1) as f32 / total_w as f32) * 100.0).round() as u8
                } else {
                    0
                };
                NicSteeringRole::LoadBalanceActive { share_pct: share }
            }
            EngineRoutingMode::BandwidthSpillover => {
                if self.active_primary == Some(nic.id) {
                    NicSteeringRole::ActivePrimary
                } else if self.spillover_engaged {
                    NicSteeringRole::FailoverActive
                } else {
                    NicSteeringRole::Standby
                }
            }
            EngineRoutingMode::FailoverRecover | EngineRoutingMode::CostLatencySmart => {
                if self.active_primary == Some(nic.id) {
                    let ordered = Self::ordered_enabled_nics(policy);
                    if ordered.first().is_some_and(|p| p.id == nic.id) {
                        NicSteeringRole::ActivePrimary
                    } else {
                        NicSteeringRole::FailoverActive
                    }
                } else {
                    NicSteeringRole::Standby
                }
            }
        }
    }

    /// Selects the egress interface or action for a packet/flow according to `RoutePolicy` and `EngineRoutingMode`.
    pub fn select_nic(
        &mut self,
        policy: &PolicySet,
        steer: RoutePolicy,
        flow_hash: u64,
        health: &HashMap<NicId, NicHealthMetrics>,
        bps_by_nic: &HashMap<NicId, u64>,
        now: Instant,
    ) -> SteerDecision {
        match steer {
            RoutePolicy::Block => return SteerDecision::Drop,
            RoutePolicy::Pin(nic_id) => {
                let valid = policy.nics.iter().any(|n| n.id == nic_id && n.enabled);
                return if valid {
                    SteerDecision::Route(nic_id)
                } else {
                    SteerDecision::Drop
                };
            }
            RoutePolicy::Bypass => {
                let best = Self::candidate_nics(policy, health, true, false)
                    .first()
                    .map(|n| n.id);
                return SteerDecision::Bypass(best);
            }
            RoutePolicy::Auto | RoutePolicy::AutoEco => {}
        }

        let allow_metered = steer != RoutePolicy::AutoEco;
        let candidates = Self::candidate_nics(
            policy,
            health,
            allow_metered,
            policy.routing_mode == EngineRoutingMode::BandwidthSpillover,
        );
        if candidates.is_empty() {
            return SteerDecision::Drop;
        }

        // Sticky flow lookup applies to multi-link modes only; in `FailoverRecover`,
        // `Auto`/`AutoEco` must strictly steer exclusively to the single active link.
        if policy.routing_mode != EngineRoutingMode::FailoverRecover {
            if let Some(entry) = self.sticky_flows.get(&flow_hash) {
                let (sticky_nic, ts) = *entry;
                if now.saturating_duration_since(ts) <= STICKY_TTL
                    && candidates.iter().any(|c| c.id == sticky_nic)
                {
                    return SteerDecision::Route(sticky_nic);
                }
            }
        }

        let chosen = match policy.routing_mode {
            EngineRoutingMode::FailoverRecover => {
                if let Some(active) = self.active_primary {
                    if candidates.iter().any(|c| c.id == active) {
                        active
                    } else {
                        candidates[0].id
                    }
                } else {
                    candidates[0].id
                }
            }
            EngineRoutingMode::WeightedLoadBalance => {
                self.pick_weighted_lb(&candidates, policy.lb_strategy, flow_hash, bps_by_nic)
            }
            EngineRoutingMode::CostLatencySmart => {
                let mut pool: Vec<&NicPolicy> = candidates
                    .iter()
                    .copied()
                    .filter(|n| !n.is_metered)
                    .collect();
                if pool.is_empty() {
                    pool = candidates;
                }
                pool.sort_by(|a, b| {
                    let ra = health
                        .get(&a.id)
                        .and_then(|h| h.wan_rtt_ms)
                        .unwrap_or(f32::MAX);
                    let rb = health
                        .get(&b.id)
                        .and_then(|h| h.wan_rtt_ms)
                        .unwrap_or(f32::MAX);
                    ra.total_cmp(&rb)
                        .then_with(|| a.priority_rank.cmp(&b.priority_rank))
                });
                pool[0].id
            }
            EngineRoutingMode::BandwidthSpillover => {
                let primary = self
                    .active_primary
                    .filter(|p| candidates.iter().any(|c| c.id == *p))
                    .unwrap_or(candidates[0].id);

                if self.spillover_engaged {
                    candidates
                        .iter()
                        .find(|c| c.id != primary)
                        .map(|c| c.id)
                        .unwrap_or(primary)
                } else {
                    primary
                }
            }
        };

        if policy.routing_mode != EngineRoutingMode::FailoverRecover {
            self.sticky_flows.insert(flow_hash, (chosen, now));
        }
        SteerDecision::Route(chosen)
    }

    fn pick_weighted_lb(
        &self,
        candidates: &[&NicPolicy],
        strategy: LoadBalanceStrategy,
        flow_hash: u64,
        bps_by_nic: &HashMap<NicId, u64>,
    ) -> NicId {
        let total_w: u64 = candidates
            .iter()
            .map(|c| (c.lb_weight.max(1)) as u64)
            .sum();

        match strategy {
            LoadBalanceStrategy::StickyIpHash => {
                let mut slot = flow_hash % total_w.max(1);
                for c in candidates {
                    let w = c.lb_weight.max(1) as u64;
                    if slot < w {
                        return c.id;
                    }
                    slot -= w;
                }
                candidates[0].id
            }
            LoadBalanceStrategy::WeightedRoundRobin => {
                let cursor = self.wrr_cursor.fetch_add(1, Ordering::Relaxed);
                let mut slot = cursor % total_w.max(1);
                for c in candidates {
                    let w = c.lb_weight.max(1) as u64;
                    if slot < w {
                        return c.id;
                    }
                    slot -= w;
                }
                candidates[0].id
            }
            LoadBalanceStrategy::LeastUtilized => candidates
                .iter()
                .min_by_key(|c| {
                    let bps = bps_by_nic.get(&c.id).copied().unwrap_or(0);
                    let w = (c.lb_weight.max(1)) as u64;
                    bps / w
                })
                .map(|c| c.id)
                .unwrap_or(candidates[0].id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_proto::policy::{LinkClass, NicShaping};

    fn nic(id: u64, name: &str, rank: u8, weight: u8, metered: bool, role: NicRole) -> NicPolicy {
        NicPolicy {
            id: NicId(id),
            name: name.to_owned(),
            custom_alias: name.to_owned(),
            adapter_guid: format!("{{GUID-{id}}}"),
            probe_wan_target: "1.1.1.1".to_owned(),
            kill_switch_strict: false,
            priority_rank: rank,
            lb_weight: weight,
            is_metered: metered,
            enabled: true,
            class: if metered {
                LinkClass::Metered
            } else {
                LinkClass::Unmetered
            },
            role,
            spillover_kbps: 0,
            shaping: NicShaping::default(),
        }
    }

    #[test]
    fn failover_and_recovery_cooldown_with_rst_flush() {
        let mut router = MultiWanRouter::new();
        let mut pol = PolicySet {
            nics: vec![
                nic(1, "Wi-Fi", 1, 50, false, NicRole::Primary),
                nic(2, "Ethernet", 2, 50, false, NicRole::Backup),
            ],
            ..PolicySet::default()
        };
        pol.multi_wan.failover_consecutive_fails = 3;
        pol.multi_wan.flush_tcp_rst_on_failover = true;
        pol.multi_wan.recovery_cooldown_secs = 15;
        pol.multi_wan.recovery_max_rtt_ms = 80;

        let mut health = HashMap::new();
        let mut m1 = NicHealthMetrics::new(NicId(1));
        m1.record_sample(Some(2.0), Some(15.0));
        let mut m2 = NicHealthMetrics::new(NicId(2));
        m2.record_sample(Some(1.0), Some(20.0));
        health.insert(NicId(1), m1);
        health.insert(NicId(2), m2);

        let t0 = Instant::now();
        let e0 = router.evaluate_health(&pol, &health, t0, 100);
        assert_eq!(e0.active_primary, Some(NicId(1)));

        // Fail Wi-Fi 3 times -> failover to Ethernet + RST flush requested for NicId(1).
        if let Some(m) = health.get_mut(&NicId(1)) {
            m.record_sample(Some(2.0), None);
            m.record_sample(Some(2.0), None);
            m.record_sample(Some(2.0), None);
        }
        let e1 = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(2), 200);
        assert_eq!(e1.active_primary, Some(NicId(2)));
        assert_eq!(e1.failed_nics_to_rst, vec![NicId(1)]);
        assert_eq!(e1.markers.len(), 1);
        assert!(!e1.markers[0].recovery);

        // Recover Wi-Fi with 3 consecutive healthy gateway+WAN probes (< 80ms) -> must wait 15s cooldown before switchback.
        if let Some(m) = health.get_mut(&NicId(1)) {
            for _ in 0..RECOVERY_MIN_CONSECUTIVE_HEALTHY {
                m.record_sample(Some(2.0), Some(12.0));
            }
        }
        let e2 = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(5), 300);
        assert_eq!(e2.active_primary, Some(NicId(2)));
        assert!(!e2.active_primary_changed);

        let e3 = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(14), 400);
        assert_eq!(e3.active_primary, Some(NicId(2)));
        assert!(!e3.active_primary_changed);

        let e4 = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(21), 500);
        assert_eq!(e4.active_primary, Some(NicId(1)));
        assert!(e4.active_primary_changed);
        assert_eq!(e4.failed_nics_to_rst, vec![NicId(2)]);
        assert_eq!(e4.markers.len(), 1);
        assert!(e4.markers[0].recovery);
    }

    #[test]
    fn failover_recover_strictly_routes_to_recovered_primary_and_never_standby() {
        let mut router = MultiWanRouter::new();
        let mut pol = PolicySet {
            nics: vec![
                nic(14, "Wi-Fi", 1, 50, false, NicRole::Primary),
                nic(15, "Ethernet 3", 2, 50, true, NicRole::Backup),
            ],
            routing_mode: EngineRoutingMode::FailoverRecover,
            ..PolicySet::default()
        };
        pol.multi_wan.failover_consecutive_fails = 2;
        pol.multi_wan.recovery_cooldown_secs = 5;
        pol.multi_wan.flush_tcp_rst_on_failover = true;

        let mut health = HashMap::new();
        let mut m1 = NicHealthMetrics::new(NicId(14));
        m1.record_sample(Some(3.0), Some(15.0));
        let mut m2 = NicHealthMetrics::new(NicId(15));
        m2.record_sample(Some(2.0), Some(22.0));
        health.insert(NicId(14), m1);
        health.insert(NicId(15), m2);

        let t0 = Instant::now();
        let bps = HashMap::new();
        assert_eq!(router.evaluate_health(&pol, &health, t0, 1).active_primary, Some(NicId(14)));

        // Fail Wi-Fi -> Ethernet 3 becomes active backup; steer active flows over Ethernet 3.
        if let Some(m) = health.get_mut(&NicId(14)) {
            m.record_sample(None, None);
            m.record_sample(None, None);
        }
        let fail_ev = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(1), 2);
        assert_eq!(fail_ev.active_primary, Some(NicId(15)));
        assert!(fail_ev.active_primary_changed);
        assert_eq!(
            router.select_nic(&pol, RoutePolicy::Auto, 777_001, &health, &bps, t0 + Duration::from_secs(2)),
            SteerDecision::Route(NicId(15))
        );

        // Recover Wi-Fi cleanly past hold-down -> Ethernet 3 goes Standby, ALL AutoSmart flows go to Wi-Fi.
        if let Some(m) = health.get_mut(&NicId(14)) {
            for _ in 0..RECOVERY_MIN_CONSECUTIVE_HEALTHY {
                m.record_sample(Some(3.0), Some(14.0));
            }
        }
        let _ = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(3), 3);
        let rec_ev = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(9), 4);
        assert_eq!(rec_ev.active_primary, Some(NicId(14)));
        assert!(rec_ev.active_primary_changed);
        assert_eq!(rec_ev.failed_nics_to_rst, vec![NicId(15)]);
        assert_eq!(
            router.steering_role_for(&pol, &pol.nics[0], &health, t0 + Duration::from_secs(9)),
            NicSteeringRole::ActivePrimary
        );
        assert_eq!(
            router.steering_role_for(&pol, &pol.nics[1], &health, t0 + Duration::from_secs(9)),
            NicSteeringRole::Standby
        );

        // Both previously seen and fresh flow hashes must route strictly to Wi-Fi (14), never Standby (15).
        assert_eq!(
            router.select_nic(&pol, RoutePolicy::Auto, 777_001, &health, &bps, t0 + Duration::from_secs(9)),
            SteerDecision::Route(NicId(14))
        );
        assert_eq!(
            router.select_nic(&pol, RoutePolicy::Auto, 888_002, &health, &bps, t0 + Duration::from_secs(9)),
            SteerDecision::Route(NicId(14))
        );
        assert_eq!(
            router.select_nic(&pol, RoutePolicy::AutoEco, 999_003, &health, &bps, t0 + Duration::from_secs(9)),
            SteerDecision::Route(NicId(14))
        );
    }

    #[test]
    fn recovery_hold_down_requires_consecutive_healthy_probes_before_switchback() {
        let mut router = MultiWanRouter::new();
        let mut pol = PolicySet {
            nics: vec![
                nic(1, "Wi-Fi", 1, 50, false, NicRole::Primary),
                nic(2, "USB Tether", 2, 50, true, NicRole::Backup),
            ],
            ..PolicySet::default()
        };
        pol.multi_wan.failover_consecutive_fails = 2;
        pol.multi_wan.recovery_cooldown_secs = 2; // MIN_RECOVERY_HOLD_SECS (5s) still enforces settle window.

        let mut health = HashMap::new();
        let mut m1 = NicHealthMetrics::new(NicId(1));
        m1.record_sample(Some(2.0), Some(15.0));
        let mut m2 = NicHealthMetrics::new(NicId(2));
        m2.record_sample(Some(1.0), Some(20.0));
        health.insert(NicId(1), m1);
        health.insert(NicId(2), m2);

        let t0 = Instant::now();
        let _ = router.evaluate_health(&pol, &health, t0, 1);

        // Trigger failover to NicId(2).
        if let Some(m) = health.get_mut(&NicId(1)) {
            m.record_sample(None, None);
            m.record_sample(None, None);
        }
        assert_eq!(
            router.evaluate_health(&pol, &health, t0 + Duration::from_secs(1), 2).active_primary,
            Some(NicId(2))
        );

        // Single transient healthy WAN probe (missing gateway or < 3 consecutive) must NOT start switchback.
        if let Some(m) = health.get_mut(&NicId(1)) {
            m.record_sample(Some(2.0), Some(15.0));
        }
        assert_eq!(
            router.evaluate_health(&pol, &health, t0 + Duration::from_secs(10), 3).active_primary,
            Some(NicId(2))
        );

        // Second healthy probe still below RECOVERY_MIN_CONSECUTIVE_HEALTHY (3) -> remains on NicId(2).
        if let Some(m) = health.get_mut(&NicId(1)) {
            m.record_sample(Some(2.0), Some(15.0));
        }
        assert_eq!(
            router.evaluate_health(&pol, &health, t0 + Duration::from_secs(20), 4).active_primary,
            Some(NicId(2))
        );

        // Third consecutive healthy gateway+WAN probe starts hold-down window, then switches after MIN_RECOVERY_HOLD_SECS (5s).
        if let Some(m) = health.get_mut(&NicId(1)) {
            m.record_sample(Some(2.0), Some(15.0));
        }
        let start_hold = t0 + Duration::from_secs(21);
        assert_eq!(
            router.evaluate_health(&pol, &health, start_hold, 5).active_primary,
            Some(NicId(2))
        );
        assert_eq!(
            router.evaluate_health(&pol, &health, start_hold + Duration::from_secs(4), 6).active_primary,
            Some(NicId(2))
        );
        let switched = router.evaluate_health(&pol, &health, start_hold + Duration::from_secs(5), 7);
        assert_eq!(switched.active_primary, Some(NicId(1)));
        assert!(switched.active_primary_changed);
    }

    #[test]
    fn auto_eco_never_uses_metered_nics_in_cost_latency_mode() {
        let mut router = MultiWanRouter::new();
        let pol = PolicySet {
            nics: vec![
                nic(1, "Wi-Fi", 1, 50, false, NicRole::Primary),
                nic(2, "USB LTE", 2, 50, true, NicRole::Backup),
            ],
            routing_mode: EngineRoutingMode::CostLatencySmart,
            ..PolicySet::default()
        };

        let mut health = HashMap::new();
        let mut m1 = NicHealthMetrics::new(NicId(1));
        m1.record_sample(Some(2.0), None);
        m1.record_sample(Some(2.0), None);
        m1.record_sample(Some(2.0), None); // Wi-Fi down
        let mut m2 = NicHealthMetrics::new(NicId(2));
        m2.record_sample(Some(1.0), Some(18.0)); // USB LTE up & fast, but metered
        health.insert(NicId(1), m1);
        health.insert(NicId(2), m2);

        let now = Instant::now();
        let bps = HashMap::new();
        assert_eq!(
            router.select_nic(&pol, RoutePolicy::AutoEco, 10, &health, &bps, now),
            SteerDecision::Drop
        );
        assert_eq!(
            router.select_nic(&pol, RoutePolicy::Auto, 11, &health, &bps, now),
            SteerDecision::Route(NicId(2))
        );
    }

    #[test]
    fn weighted_lb_and_spillover_ewma_2s_hold() {
        let mut router = MultiWanRouter::new();
        let mut pol = PolicySet {
            nics: vec![
                nic(1, "Fiber", 1, 80, false, NicRole::Primary),
                nic(2, "Cable", 2, 20, false, NicRole::Backup),
            ],
            routing_mode: EngineRoutingMode::WeightedLoadBalance,
            lb_strategy: LoadBalanceStrategy::WeightedRoundRobin,
            ..PolicySet::default()
        };
        let health = HashMap::new();
        let bps = HashMap::new();
        let t0 = Instant::now();

        let mut c1 = 0;
        let mut c2 = 0;
        for i in 0..100 {
            match router.select_nic(&pol, RoutePolicy::Auto, 1000 + i, &health, &bps, t0) {
                SteerDecision::Route(NicId(1)) => c1 += 1,
                SteerDecision::Route(NicId(2)) => c2 += 1,
                other => panic!("unexpected decision {other:?}"),
            }
        }
        assert_eq!(c1, 80);
        assert_eq!(c2, 20);

        // Switch to BandwidthSpillover and verify EWMA alpha=0.25 + 2.0s hold window.
        pol.nics[1].role = NicRole::Spillover;
        pol.routing_mode = EngineRoutingMode::BandwidthSpillover;
        let _ = router.evaluate_health(&pol, &health, t0, 1);

        // Seed EWMA at 0% then drive high utilization samples above 80% trigger.
        router.update_spillover_utilization(NicId(1), 0.0, &pol.multi_wan, t0);
        for s in 1..=10 {
            router.update_spillover_utilization(
                NicId(1),
                100.0,
                &pol.multi_wan,
                t0 + Duration::from_millis(s * 300),
            );
        }
        assert!(router.is_spillover_engaged());

        // Drop utilization immediately (< 2s since flip) -> hold window keeps spillover engaged.
        router.update_spillover_utilization(
            NicId(1),
            0.0,
            &pol.multi_wan,
            t0 + Duration::from_millis(3100),
        );
        assert!(router.is_spillover_engaged());

        // Keep low utilization past the 2.0s hold window -> spillover releases.
        for s in 1..=10 {
            router.update_spillover_utilization(
                NicId(1),
                0.0,
                &pol.multi_wan,
                t0 + Duration::from_secs(6) + Duration::from_millis(s * 200),
            );
        }
        assert!(!router.is_spillover_engaged());
    }

    #[test]
    fn single_transient_probe_failure_or_rtt_spike_does_not_trigger_failover() {
        let mut router = MultiWanRouter::new();
        let mut pol = PolicySet {
            nics: vec![
                nic(14, "Wi-Fi", 1, 50, false, NicRole::Primary),
                nic(15, "Ethernet 3", 2, 50, true, NicRole::Backup),
            ],
            routing_mode: EngineRoutingMode::FailoverRecover,
            ..PolicySet::default()
        };
        pol.multi_wan.failover_consecutive_fails = 2;
        pol.multi_wan.failover_max_loss_pct = 5;
        pol.multi_wan.failover_max_rtt_ms = 150;

        let mut health = HashMap::new();
        let mut m1 = NicHealthMetrics::new(NicId(14));
        for _ in 0..10 {
            m1.record_sample(Some(2.0), Some(18.0));
        }
        let mut m2 = NicHealthMetrics::new(NicId(15));
        m2.record_sample(Some(1.0), Some(25.0));
        health.insert(NicId(14), m1);
        health.insert(NicId(15), m2);

        let t0 = Instant::now();
        let init_ev = router.evaluate_health(&pol, &health, t0, 100);
        assert_eq!(init_ev.active_primary, Some(NicId(14)));

        // Single transient failed probe raises loss_pct above 5% (1/11 = 9.1%), but must NOT fail over.
        if let Some(m) = health.get_mut(&NicId(14)) {
            m.record_sample(None, None);
            assert_eq!(m.consecutive_fails, 1);
            assert!(m.up);
        }
        let single_miss_ev = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(1), 200);
        assert_eq!(single_miss_ev.active_primary, Some(NicId(14)));
        assert!(!single_miss_ev.active_primary_changed);
        assert!(single_miss_ev.markers.is_empty());

        // Recover with 1 healthy probe, then inject 1 transient RTT spike (> 150ms) -> still must NOT fail over.
        if let Some(m) = health.get_mut(&NicId(14)) {
            m.record_sample(Some(2.0), Some(18.0));
            m.record_sample(Some(2.0), Some(250.0));
        }
        let single_spike_ev = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(2), 300);
        assert_eq!(single_spike_ev.active_primary, Some(NicId(14)));
        assert!(!single_spike_ev.active_primary_changed);
        assert!(single_spike_ev.markers.is_empty());

        // Two consecutive failed probes -> must fail over to Ethernet 3 and emit 1 FAILOVER marker.
        if let Some(m) = health.get_mut(&NicId(14)) {
            m.record_sample(None, None);
            m.record_sample(None, None);
            assert!(!m.up);
        }
        let real_fail_ev = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(3), 400);
        assert_eq!(real_fail_ev.active_primary, Some(NicId(15)));
        assert!(real_fail_ev.active_primary_changed);
        assert_eq!(real_fail_ev.markers.len(), 1);
        assert!(!real_fail_ev.markers[0].recovery);
    }

    #[test]
    fn data_plane_stall_feedback_triggers_failover_to_standby_nic() {
        let mut router = MultiWanRouter::new();
        let mut pol = PolicySet {
            nics: vec![
                nic(14, "Wi-Fi", 1, 50, false, NicRole::Primary),
                nic(15, "Ethernet 3", 2, 50, true, NicRole::Backup),
            ],
            routing_mode: EngineRoutingMode::FailoverRecover,
            ..PolicySet::default()
        };
        pol.multi_wan.failover_consecutive_fails = 2;
        pol.multi_wan.flush_tcp_rst_on_failover = true;

        let mut health = HashMap::new();
        let mut m1 = NicHealthMetrics::new(NicId(14));
        m1.record_sample(Some(2.0), Some(15.0));
        let mut m2 = NicHealthMetrics::new(NicId(15));
        m2.record_sample(Some(1.0), Some(20.0));
        health.insert(NicId(14), m1);
        health.insert(NicId(15), m2);

        let t0 = Instant::now();
        let bps = HashMap::new();
        assert_eq!(
            router.evaluate_health(&pol, &health, t0, 1).active_primary,
            Some(NicId(14))
        );

        // Simulate data-plane stall feedback injecting 2 failure samples for stalled Wi-Fi.
        if let Some(m) = health.get_mut(&NicId(14)) {
            m.record_sample(None, None);
            m.record_sample(None, None);
        }
        let ev = router.evaluate_health(&pol, &health, t0 + Duration::from_secs(1), 2);
        assert_eq!(ev.active_primary, Some(NicId(15)));
        assert!(ev.active_primary_changed);
        assert_eq!(ev.failed_nics_to_rst, vec![NicId(14)]);
        assert_eq!(ev.markers.len(), 1);
        assert_eq!(ev.markers[0].label, "FAILOVER: Wi-Fi -> Ethernet 3");
        assert_eq!(
            router.select_nic(&pol, RoutePolicy::Auto, 4242, &health, &bps, t0 + Duration::from_secs(1)),
            SteerDecision::Route(NicId(15))
        );
    }
}
