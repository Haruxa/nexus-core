//! Safe-Rust packet processing pipeline combining ProcessResolver, Conntrack, RuleEngine,
//! DesyncStrategy, atomic hot-reloadable policy, and live telemetry counters.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use nexus_config::{RuleAction, RulesConfig};
use nexus_policy::{FlowInput, RuleEngine};
use serde::{Deserialize, Serialize};

use crate::conntrack::{Conntrack, FlowKey};
use crate::desync::{DesyncOutput, DesyncStrategy, apply_desync};
use crate::inspect::{L7Inspect, inspect_tcp_payload, inspect_udp_payload};
use crate::packet::{TransportProto, parse_packet, tcp_flags};

/// Platform-injectable process resolver mapping an outbound local socket to its executable basename
/// (e.g. `discord.exe`, `java.exe`).
pub trait ProcessResolver: Send + Sync + std::fmt::Debug {
    /// Resolves the lowercase executable filename owning `(proto, local_ip, local_port)`.
    fn resolve_process(
        &self,
        proto: TransportProto,
        local_ip: IpAddr,
        local_port: u16,
    ) -> Option<String>;
}

/// No-op resolver used on non-Windows platforms or when per-app attribution is disabled.
#[derive(Debug, Default)]
pub struct NoopProcessResolver;

impl ProcessResolver for NoopProcessResolver {
    fn resolve_process(
        &self,
        _proto: TransportProto,
        _local_ip: IpAddr,
        _local_port: u16,
    ) -> Option<String> {
        None
    }
}

/// Live atomic packet telemetry counters exposed via `/v1/engine/stats`.
#[derive(Debug, Default)]
pub struct EngineStats {
    pub packets_total: AtomicU64,
    pub packets_desynced: AtomicU64,
    pub packets_direct: AtomicU64,
    pub packets_blocked: AtomicU64,
    pub packets_emitted: AtomicU64,
    pub tls_handshakes: AtomicU64,
    pub quic_initials: AtomicU64,
    pub http_requests: AtomicU64,
    pub app_rule_hits: AtomicU64,
}

/// Serializable point-in-time snapshot of live engine statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatsSnapshot {
    pub packets_total: u64,
    pub packets_desynced: u64,
    pub packets_direct: u64,
    pub packets_blocked: u64,
    pub packets_emitted: u64,
    pub tls_handshakes: u64,
    pub quic_initials: u64,
    pub http_requests: u64,
    pub app_rule_hits: u64,
    pub active_flows: usize,
}

impl EngineStats {
    #[must_use]
    pub fn snapshot(&self, active_flows: usize) -> EngineStatsSnapshot {
        EngineStatsSnapshot {
            packets_total: self.packets_total.load(Ordering::Relaxed),
            packets_desynced: self.packets_desynced.load(Ordering::Relaxed),
            packets_direct: self.packets_direct.load(Ordering::Relaxed),
            packets_blocked: self.packets_blocked.load(Ordering::Relaxed),
            packets_emitted: self.packets_emitted.load(Ordering::Relaxed),
            tls_handshakes: self.tls_handshakes.load(Ordering::Relaxed),
            quic_initials: self.quic_initials.load(Ordering::Relaxed),
            http_requests: self.http_requests.load(Ordering::Relaxed),
            app_rule_hits: self.app_rule_hits.load(Ordering::Relaxed),
            active_flows,
        }
    }
}

/// Atomically swappable policy bundle (rules + desync strategy).
#[derive(Debug, Clone)]
pub struct EnginePolicy {
    pub rules: RulesConfig,
    pub strategy: DesyncStrategy,
    /// When `true` and no explicit rule matches, TLS/HTTP/QUIC handshakes still undergo desync.
    pub desync_unmatched_handshakes: bool,
}

impl Default for EnginePolicy {
    fn default() -> Self {
        Self {
            rules: RulesConfig::default(),
            strategy: DesyncStrategy::default(),
            desync_unmatched_handshakes: true,
        }
    }
}

/// Verdict returned by `PacketPipeline::process_outbound` for each intercepted packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketVerdict {
    /// Reinject original packet unchanged.
    ForwardOriginal,
    /// Drop packet (matched a `Block` rule).
    Drop,
    /// Suppress original packet and inject these crafted packets in order.
    Inject(Vec<Vec<u8>>),
}

#[derive(Debug)]
struct CompiledPolicy {
    raw: EnginePolicy,
    rule_engine: Option<RuleEngine>,
    has_app_rules: bool,
}

impl CompiledPolicy {
    fn from_policy(policy: EnginePolicy) -> Self {
        let has_app_rules = policy.rules.entries.iter().any(|r| r.app.is_some());
        let rule_engine = RuleEngine::compile(&policy.rules, None).ok();
        Self {
            raw: policy,
            rule_engine,
            has_app_rules,
        }
    }
}

/// Thread-safe, zero-`unsafe` packet processing core with atomic policy hot-reload.
#[derive(Debug)]
pub struct PacketPipeline {
    policy: RwLock<Arc<CompiledPolicy>>,
    conntrack: Mutex<Conntrack>,
    process_resolver: Arc<dyn ProcessResolver>,
    stats: Arc<EngineStats>,
}

impl PacketPipeline {
    #[must_use]
    pub fn new(policy: EnginePolicy, process_resolver: Arc<dyn ProcessResolver>) -> Self {
        Self {
            policy: RwLock::new(Arc::new(CompiledPolicy::from_policy(policy))),
            conntrack: Mutex::new(Conntrack::default()),
            process_resolver,
            stats: Arc::new(EngineStats::default()),
        }
    }

    /// Atomically swaps rules and/or desync strategy without interrupting active connections.
    pub fn update_policy(&self, next: EnginePolicy) {
        let compiled = Arc::new(CompiledPolicy::from_policy(next));
        if let Ok(mut guard) = self.policy.write() {
            *guard = compiled;
        }
    }

    /// Returns a cloned snapshot of the active policy.
    #[must_use]
    pub fn current_policy(&self) -> Arc<EnginePolicy> {
        self.policy
            .read()
            .map(|g| Arc::new(g.raw.clone()))
            .unwrap_or_else(|_| Arc::new(EnginePolicy::default()))
    }

    fn current_compiled(&self) -> Arc<CompiledPolicy> {
        self.policy
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(CompiledPolicy::from_policy(EnginePolicy::default())))
    }

    /// Returns live engine counters + active flow count.
    #[must_use]
    pub fn stats_snapshot(&self) -> EngineStatsSnapshot {
        let active = self.conntrack.lock().map_or(0, |c| c.len());
        self.stats.snapshot(active)
    }

    /// Clears connection tracking state (called on engine stop).
    pub fn clear_conntrack(&self) {
        if let Ok(mut ct) = self.conntrack.lock() {
            ct.clear();
        }
    }

    /// Processes a single outbound raw IP packet and decides whether to forward, drop, or desync.
    #[must_use]
    pub fn process_outbound(&self, raw: &[u8]) -> PacketVerdict {
        self.stats.packets_total.fetch_add(1, Ordering::Relaxed);

        let Some(parsed) = parse_packet(raw) else {
            self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
            return PacketVerdict::ForwardOriginal;
        };

        let key = FlowKey {
            proto: parsed.proto,
            src_ip: parsed.src_ip,
            src_port: parsed.src_port,
            dst_ip: parsed.dst_ip,
            dst_port: parsed.dst_port,
        };

        // Clean up conntrack entry on TCP FIN/RST.
        if parsed.proto == TransportProto::Tcp
            && (parsed.tcp_flags & (tcp_flags::FIN | tcp_flags::RST)) != 0
        {
            if let Ok(mut ct) = self.conntrack.lock() {
                ct.remove(&key);
            }
            self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
            return PacketVerdict::ForwardOriginal;
        }

        let payload = parsed.payload(raw);
        if payload.is_empty() {
            self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
            return PacketVerdict::ForwardOriginal;
        }

        let compiled = self.current_compiled();
        let now = Instant::now();

        // Fast-path: already-desynced established streams skip L7 inspection, rule evaluation,
        // and Windows process-table lookups completely (huge speedup on web & video loading).
        {
            let Ok(mut ct) = self.conntrack.lock() else {
                self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
                return PacketVerdict::ForwardOriginal;
            };
            let st = ct.touch(key, now);
            st.data_packets_seen = st.data_packets_seen.saturating_add(1);
            if st.desynced && st.cached_action != Some(RuleAction::Block) {
                self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
                return PacketVerdict::ForwardOriginal;
            }
            // Only query Windows IP Helper process table when rules actually contain PROCESS-NAME.
            if compiled.has_app_rules && st.cached_process.is_none() && st.data_packets_seen <= 2 {
                st.cached_process = self.process_resolver.resolve_process(
                    parsed.proto,
                    parsed.src_ip,
                    parsed.src_port,
                );
            }
        }

        // Inspect L7 protocol only on initial/undesynced payload packets.
        let l7 = match parsed.proto {
            TransportProto::Tcp => inspect_tcp_payload(payload),
            TransportProto::Udp => inspect_udp_payload(payload),
        };
        let extracted_domain: Option<String> = match &l7 {
            L7Inspect::TlsClientHello(tls) => {
                self.stats.tls_handshakes.fetch_add(1, Ordering::Relaxed);
                tls.sni.clone()
            }
            L7Inspect::HttpRequest(http) => {
                self.stats.http_requests.fetch_add(1, Ordering::Relaxed);
                Some(http.host.clone())
            }
            L7Inspect::QuicInitial(_) => {
                self.stats.quic_initials.fetch_add(1, Ordering::Relaxed);
                None
            }
            L7Inspect::Unknown => None,
        };

        let (process_name, domain_for_match) = {
            let Ok(mut ct) = self.conntrack.lock() else {
                self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
                return PacketVerdict::ForwardOriginal;
            };
            let st = ct.touch(key, now);
            if st.cached_sni.is_none() && extracted_domain.is_some() {
                st.cached_sni = extracted_domain.clone();
            }
            (
                st.cached_process.clone(),
                st.cached_sni.clone().or(extracted_domain),
            )
        };

        let policy = &compiled.raw;
        let flow_input = FlowInput {
            domain: domain_for_match,
            ip: Some(parsed.dst_ip),
            port: Some(parsed.dst_port),
            protocol: Some(parsed.proto.as_str().to_string()),
            app: process_name.clone(),
        };
        let (action, fallback_used, matched_rule_id) = match &compiled.rule_engine {
            Some(engine) => {
                let decision = engine.explain(&flow_input);
                (
                    decision.action,
                    decision.fallback_used,
                    decision.matched_rule_id,
                )
            }
            None => (policy.rules.default, true, None),
        };

        if !fallback_used
            && process_name.is_some()
            && matched_rule_id.as_deref().is_some_and(|mid| {
                policy
                    .rules
                    .entries
                    .iter()
                    .any(|r| r.id == mid && r.app.is_some())
            })
        {
            self.stats.app_rule_hits.fetch_add(1, Ordering::Relaxed);
        }

        let should_block = action == RuleAction::Block;
        let should_desync = if should_block {
            false
        } else if !fallback_used {
            // Explicit rule matched! `Direct` strictly bypasses desync; `Zapret2` desyncs.
            action == RuleAction::Zapret2
        } else {
            // Default fallback: either `rules.default == Zapret2` or `desync_unmatched_handshakes`
            action == RuleAction::Zapret2
                || (policy.desync_unmatched_handshakes && !matches!(l7, L7Inspect::Unknown))
        };

        if let Ok(mut ct) = self.conntrack.lock() {
            let st = ct.touch(key, now);
            st.cached_action = Some(action);
        }

        if should_block {
            self.stats.packets_blocked.fetch_add(1, Ordering::Relaxed);
            return PacketVerdict::Drop;
        }

        if !should_desync || matches!(l7, L7Inspect::Unknown) {
            self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
            return PacketVerdict::ForwardOriginal;
        }

        match apply_desync(raw, &parsed, &policy.strategy) {
            DesyncOutput::PassThrough => {
                self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
                PacketVerdict::ForwardOriginal
            }
            DesyncOutput::Drop => {
                self.stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
                PacketVerdict::Drop
            }
            DesyncOutput::Emit(packets) => {
                if let Ok(mut ct) = self.conntrack.lock() {
                    let st = ct.touch(key, now);
                    st.desynced = true;
                }
                self.stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .packets_emitted
                    .fetch_add(u64::try_from(packets.len()).unwrap_or(0), Ordering::Relaxed);
                PacketVerdict::Inject(packets)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    use nexus_config::RuleEntry;

    use super::*;
    use crate::inspect::build_tls_client_hello;
    use crate::packet::build_ipv4_tcp_packet;

    #[derive(Debug)]
    struct MapProcessResolver(HashMap<u16, String>);

    impl ProcessResolver for MapProcessResolver {
        fn resolve_process(
            &self,
            _proto: TransportProto,
            _local_ip: IpAddr,
            local_port: u16,
        ) -> Option<String> {
            self.0.get(&local_port).cloned()
        }
    }

    #[test]
    fn per_app_direct_rule_bypasses_desync_while_discord_desyncs() {
        let mut proc_map = HashMap::new();
        proc_map.insert(50001, "java.exe".to_string());
        proc_map.insert(50002, "discord.exe".to_string());

        let policy = EnginePolicy {
            rules: RulesConfig {
                default: RuleAction::Direct,
                entries: vec![
                    RuleEntry {
                        id: "mc-direct".to_string(),
                        action: RuleAction::Direct,
                        domain: None,
                        ip_cidr: None,
                        port: None,
                        protocol: None,
                        app: Some("java.exe".to_string()),
                    },
                    RuleEntry {
                        id: "discord-desync".to_string(),
                        action: RuleAction::Zapret2,
                        domain: None,
                        ip_cidr: None,
                        port: None,
                        protocol: None,
                        app: Some("discord.exe".to_string()),
                    },
                ],
            },
            strategy: DesyncStrategy::default(),
            desync_unmatched_handshakes: false,
        };

        let pipe = PacketPipeline::new(policy, Arc::new(MapProcessResolver(proc_map)));
        let hello = build_tls_client_hello("discord.com");

        // java.exe matches DIRECT -> ForwardOriginal
        let java_pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(162, 159, 135, 232),
            50001,
            443,
            100,
            1,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &hello,
        );
        assert_eq!(
            pipe.process_outbound(&java_pkt),
            PacketVerdict::ForwardOriginal
        );

        // discord.exe matches Zapret2 -> Inject split segments
        let disc_pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(162, 159, 135, 232),
            50002,
            443,
            200,
            1,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &hello,
        );
        match pipe.process_outbound(&disc_pkt) {
            PacketVerdict::Inject(segs) => assert!(segs.len() >= 2),
            other => panic!("expected Inject for discord.exe, got {other:?}"),
        }

        let stats = pipe.stats_snapshot();
        assert_eq!(stats.packets_desynced, 1);
        assert_eq!(stats.packets_direct, 1);
        assert_eq!(stats.app_rule_hits, 2);
    }

    #[test]
    fn block_rule_drops_matching_domain_packet() {
        let policy = EnginePolicy {
            rules: RulesConfig {
                default: RuleAction::Direct,
                entries: vec![RuleEntry {
                    id: "block-ads".to_string(),
                    action: RuleAction::Block,
                    domain: Some("ads.example.com".to_string()),
                    ip_cidr: None,
                    port: None,
                    protocol: None,
                    app: None,
                }],
            },
            strategy: DesyncStrategy::default(),
            desync_unmatched_handshakes: false,
        };
        let pipe = PacketPipeline::new(policy, Arc::new(NoopProcessResolver));
        let hello = build_tls_client_hello("sub.ads.example.com");
        let pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(93, 184, 216, 34),
            54000,
            443,
            1,
            1,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &hello,
        );
        assert_eq!(pipe.process_outbound(&pkt), PacketVerdict::Drop);
        assert_eq!(pipe.stats_snapshot().packets_blocked, 1);
    }

    #[test]
    fn atomic_policy_hot_reload_takes_effect_immediately() {
        let pipe = PacketPipeline::new(
            EnginePolicy {
                rules: RulesConfig::default(),
                strategy: DesyncStrategy::default(),
                desync_unmatched_handshakes: false,
            },
            Arc::new(NoopProcessResolver),
        );
        let hello = build_tls_client_hello("youtube.com");
        let pkt1 = build_ipv4_tcp_packet(
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(142, 250, 74, 46),
            60001,
            443,
            1,
            1,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &hello,
        );
        assert_eq!(pipe.process_outbound(&pkt1), PacketVerdict::ForwardOriginal);

        // Atomically hot-reload policy to desync unmatched handshakes
        pipe.update_policy(EnginePolicy {
            rules: RulesConfig::default(),
            strategy: DesyncStrategy::preset("sni_shield"),
            desync_unmatched_handshakes: true,
        });

        let pkt2 = build_ipv4_tcp_packet(
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(142, 250, 74, 46),
            60002,
            443,
            1,
            1,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &hello,
        );
        assert!(matches!(
            pipe.process_outbound(&pkt2),
            PacketVerdict::Inject(_)
        ));
    }
}
