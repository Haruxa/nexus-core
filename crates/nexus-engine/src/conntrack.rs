//! Bounded 5-tuple connection tracker (`Conntrack`) preventing bulk stream mutation.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use nexus_config::RuleAction;

use crate::packet::TransportProto;

/// Hard cap on simultaneously tracked flows to guarantee bounded memory under load.
pub const MAX_TRACKED_FLOWS: usize = 16_384;

/// Idle flow expiration threshold.
pub const FLOW_IDLE_TTL: Duration = Duration::from_secs(60);

/// Canonical 5-tuple identifying an outbound transport flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: TransportProto,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

/// Per-flow state cached across packets of the same connection.
#[derive(Debug, Clone)]
pub struct FlowState {
    pub first_seen: Instant,
    pub last_seen: Instant,
    pub last_voice_desync: Option<Instant>,
    pub data_packets_seen: u32,
    pub bytes_out: u64,
    /// Remaining bytes of a multi-segment TLS ClientHello (e.g. Chrome ML-KEM > 1460 B)
    /// that must still be split so SNI in TCP packet #2 does not leak unsplit to DPI.
    pub remaining_tls_hello_bytes: usize,
    pub desynced: bool,
    pub cached_action: Option<RuleAction>,
    pub matched_rule_id: Option<String>,
    pub cached_sni: Option<String>,
    pub cached_process: Option<String>,
}

/// Point-in-time snapshot of a tracked flow exported for the Connections inspector.
#[derive(Debug, Clone)]
pub struct TrackedFlowSnapshot {
    pub key: FlowKey,
    pub state: FlowState,
}

/// Bounded in-memory connection table.
#[derive(Debug)]
pub struct Conntrack {
    flows: HashMap<FlowKey, FlowState>,
    max_flows: usize,
    idle_ttl: Duration,
}

impl Default for Conntrack {
    fn default() -> Self {
        Self::new(MAX_TRACKED_FLOWS, FLOW_IDLE_TTL)
    }
}

impl Conntrack {
    #[must_use]
    pub fn new(max_flows: usize, idle_ttl: Duration) -> Self {
        Self {
            flows: HashMap::with_capacity(max_flows.min(1024)),
            max_flows: max_flows.max(16),
            idle_ttl,
        }
    }

    /// Returns the number of currently tracked flows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Gets or creates a flow entry at `now`, performing bounded eviction if at capacity.
    pub fn touch(&mut self, key: FlowKey, now: Instant) -> &mut FlowState {
        if !self.flows.contains_key(&key) && self.flows.len() >= self.max_flows {
            self.evict(now);
        }
        let entry = self.flows.entry(key).or_insert_with(|| FlowState {
            first_seen: now,
            last_seen: now,
            last_voice_desync: None,
            data_packets_seen: 0,
            bytes_out: 0,
            remaining_tls_hello_bytes: 0,
            desynced: false,
            cached_action: None,
            matched_rule_id: None,
            cached_sni: None,
            cached_process: None,
        });
        entry.last_seen = now;
        entry
    }

    /// Returns up to `limit` non-expired tracked flows sorted newest-first by `last_seen`.
    #[must_use]
    pub fn snapshot_recent(&self, now: Instant, limit: usize) -> Vec<TrackedFlowSnapshot> {
        let mut items: Vec<TrackedFlowSnapshot> = self
            .flows
            .iter()
            .filter(|(_, st)| now.saturating_duration_since(st.last_seen) < self.idle_ttl)
            .map(|(&key, st)| TrackedFlowSnapshot {
                key,
                state: st.clone(),
            })
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.state.last_seen));
        items.truncate(limit);
        items
    }

    /// Removes a closed flow (e.g. on TCP FIN/RST).
    pub fn remove(&mut self, key: &FlowKey) {
        self.flows.remove(key);
    }

    /// Clears all tracked flows (e.g. on engine stop).
    pub fn clear(&mut self) {
        self.flows.clear();
    }

    /// Resets UDP flow counters so an atomic strategy hot-reload immediately re-primes active
    /// Discord Voice / WebRTC UDP 5-tuples without disturbing established TCP connections.
    pub fn reset_udp_flows(&mut self) {
        self.flows.retain(|k, _| k.proto != TransportProto::Udp);
    }

    fn evict(&mut self, now: Instant) {
        self.flows
            .retain(|_, st| now.saturating_duration_since(st.last_seen) < self.idle_ttl);
        if self.flows.len() >= self.max_flows {
            // Evict oldest 1/8th of entries deterministically.
            let target_remove = (self.max_flows / 8).max(1);
            let mut by_age: Vec<(FlowKey, Instant)> = self
                .flows
                .iter()
                .map(|(&k, st)| (k, st.last_seen))
                .collect();
            by_age.sort_by_key(|(_, ts)| *ts);
            for (old_key, _) in by_age.into_iter().take(target_remove) {
                self.flows.remove(&old_key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn mk_key(src_port: u16) -> FlowKey {
        FlowKey {
            proto: TransportProto::Tcp,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            src_port,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
        }
    }

    #[test]
    fn enforces_strict_upper_bound_on_tracked_flows() {
        let mut ct = Conntrack::new(16, Duration::from_secs(60));
        let now = Instant::now();
        for port in 1000..1040u16 {
            ct.touch(mk_key(port), now + Duration::from_millis(u64::from(port)));
        }
        assert!(ct.len() <= 16);
    }
}
