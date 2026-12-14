//! Safe-Rust packet processing pipeline combining ProcessResolver, Conntrack, RuleEngine,
//! DesyncStrategy, atomic hot-reloadable policy, and live telemetry counters.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use nexus_config::{RuleAction, RulesConfig};
use nexus_policy::{FlowInput, RuleEngine};
use serde::{Deserialize, Serialize};

use crate::conntrack::{Conntrack, FlowKey};
use crate::desync::{
    DesyncOutput, DesyncStrategy, NativeVoiceMethod, apply_desync_with_ttl,
    apply_tcp_continuation_split, apply_voice_udp_desync,
};
use crate::inspect::{L7Inspect, inspect_tcp_payload, inspect_udp_payload};
use crate::packet::{TransportProto, parse_packet, tcp_flags};

const VOICE_KEEPALIVE_COOLDOWN: Duration = Duration::from_secs(3);
const MAX_AUTO_TTL_ENTRIES: usize = 2048;

const fn is_voice_or_game_udp_port(dst_port: u16) -> bool {
    dst_port == 3478 || (dst_port >= 19200 && dst_port <= 19400) || dst_port >= 49152
}

/// Estimates total IP hops from a received server TTL using standard OS initial TTLs (64/128/255),
/// matching `bol-van/zapret2` `autottl`.
#[must_use]
pub const fn estimate_hops_from_incoming_ttl(incoming_ttl: u8) -> Option<u8> {
    if incoming_ttl == 0 {
        return None;
    }
    let initial = if incoming_ttl <= 64 {
        64u8
    } else if incoming_ttl <= 128 {
        128u8
    } else {
        255u8
    };
    let hops = initial.saturating_sub(incoming_ttl);
    if hops < 2 { None } else { Some(hops) }
}

/// Derives a safe decoy TTL (`3..=10`) that passes ISP TSPU while expiring before the server.
#[must_use]
pub const fn safe_decoy_ttl_from_hops(hops: u8) -> u8 {
    let delta = if hops >= 10 { 3 } else { 2 };
    let candidate = hops.saturating_sub(delta);
    if candidate < 3 {
        3
    } else if candidate > 10 {
        10
    } else {
        candidate
    }
}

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
    pub voice_handshakes: AtomicU64,
    pub http_requests: AtomicU64,
    pub app_rule_hits: AtomicU64,
    pub send_errors: AtomicU64,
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
    pub voice_handshakes: u64,
    pub http_requests: u64,
    pub app_rule_hits: u64,
    #[serde(default)]
    pub send_errors: u64,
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
            voice_handshakes: self.voice_handshakes.load(Ordering::Relaxed),
            http_requests: self.http_requests.load(Ordering::Relaxed),
            app_rule_hits: self.app_rule_hits.load(Ordering::Relaxed),
            send_errors: self.send_errors.load(Ordering::Relaxed),
            active_flows,
        }
    }
}

/// Serializable live connection entry returned by `/v1/engine/connections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveConnectionSnapshot {
    pub id: String,
    pub proto: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub host: Option<String>,
    pub process: Option<String>,
    pub action: RuleAction,
    pub matched_rule_id: Option<String>,
    pub desynced: bool,
    pub packets: u32,
    pub bytes: u64,
    pub age_ms: u64,
    pub idle_ms: u64,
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

/// Thread-safe, zero-`unsafe` packet processing core with atomic policy hot-reload and AutoTTL.
#[derive(Debug)]
pub struct PacketPipeline {
    policy: RwLock<Arc<CompiledPolicy>>,
    conntrack: Mutex<Conntrack>,
    auto_ttl_hops: Mutex<HashMap<IpAddr, u8>>,
    default_remote_hops: AtomicU8,
    process_resolver: Arc<dyn ProcessResolver>,
    stats: Arc<EngineStats>,
}

impl PacketPipeline {
    #[must_use]
    pub fn new(policy: EnginePolicy, process_resolver: Arc<dyn ProcessResolver>) -> Self {
        Self {
            policy: RwLock::new(Arc::new(CompiledPolicy::from_policy(policy))),
            conntrack: Mutex::new(Conntrack::default()),
            auto_ttl_hops: Mutex::new(HashMap::with_capacity(128)),
            default_remote_hops: AtomicU8::new(0),
            process_resolver,
            stats: Arc::new(EngineStats::default()),
        }
    }

    /// Observes an inbound TCP SYN-ACK packet (never modified) to calibrate AutoTTL hop distance
    /// for the remote server IP and rolling internet default (used for UDP voice destinations).
    pub fn observe_inbound_syn_ack(&self, raw: &[u8]) {
        let Some(parsed) = parse_packet(raw) else {
            return;
        };
        if parsed.proto != TransportProto::Tcp {
            return;
        }
        let syn_ack = tcp_flags::SYN | tcp_flags::ACK;
        if (parsed.tcp_flags & syn_ack) != syn_ack {
            return;
        }
        let Some(hops) = estimate_hops_from_incoming_ttl(parsed.ttl) else {
            return;
        };
        if let Ok(mut map) = self.auto_ttl_hops.lock() {
            if map.len() >= MAX_AUTO_TTL_ENTRIES {
                map.clear();
            }
            map.insert(parsed.src_ip, hops);
        }
        // Smooth rolling hop estimate for UDP destinations (e.g. Discord Voice `104.29.x.x`)
        let prev = self.default_remote_hops.load(Ordering::Relaxed);
        let next = if prev == 0 {
            hops
        } else {
            ((u16::from(prev) + u16::from(hops)) / 2) as u8
        };
        self.default_remote_hops.store(next, Ordering::Relaxed);
    }

    /// Returns the calibrated AutoTTL decoy TTL (`3..=10`) for `dst_ip`, or `None` if unmeasured.
    #[must_use]
    pub fn suggested_auto_ttl(&self, dst_ip: IpAddr) -> Option<u8> {
        if let Ok(map) = self.auto_ttl_hops.lock()
            && let Some(&hops) = map.get(&dst_ip)
        {
            return Some(safe_decoy_ttl_from_hops(hops));
        }
        let default_hops = self.default_remote_hops.load(Ordering::Relaxed);
        if default_hops >= 2 {
            Some(safe_decoy_ttl_from_hops(default_hops))
        } else {
            None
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

    /// Returns up to `limit` recent/active tracked flows for the live Connections monitor.
    /// Resolves missing process names on demand so normal dataplane traffic incurs zero PID lookup overhead.
    #[must_use]
    pub fn active_connections(&self, limit: usize) -> Vec<ActiveConnectionSnapshot> {
        let now = Instant::now();
        let default_action = self.current_policy().rules.default;
        let flows = match self.conntrack.lock() {
            Ok(ct) => ct.snapshot_recent(now, limit.clamp(1, 500)),
            Err(_) => return Vec::new(),
        };

        flows
            .into_iter()
            .map(|entry| {
                let st = entry.state;
                let key = entry.key;
                let process = st.cached_process.or_else(|| {
                    self.process_resolver
                        .resolve_process(key.proto, key.src_ip, key.src_port)
                });
                let age_ms =
                    u64::try_from(now.saturating_duration_since(st.first_seen).as_millis())
                        .unwrap_or(u64::MAX);
                let idle_ms =
                    u64::try_from(now.saturating_duration_since(st.last_seen).as_millis())
                        .unwrap_or(u64::MAX);
                ActiveConnectionSnapshot {
                    id: format!(
                        "{}:{}-{}:{}",
                        key.proto.as_str(),
                        key.src_port,
                        key.dst_ip,
                        key.dst_port
                    ),
                    proto: key.proto.as_str().to_string(),
                    src_port: key.src_port,
                    dst_ip: key.dst_ip.to_string(),
                    dst_port: key.dst_port,
                    host: st.cached_sni,
                    process,
                    action: st.cached_action.unwrap_or(default_action),
                    matched_rule_id: st.matched_rule_id,
                    desynced: st.desynced,
                    packets: st.data_packets_seen,
                    bytes: st.bytes_out,
                    age_ms,
                    idle_ms,
                }
            })
            .collect()
    }

    /// Clears connection tracking state (called on engine stop).
    pub fn clear_conntrack(&self) {
        if let Ok(mut ct) = self.conntrack.lock() {
            ct.clear();
        }
    }

    /// Resets tracked UDP voice flows so an atomic strategy hot-reload immediately re-primes
    /// active Discord Voice calls without disturbing established TCP streams.
    pub fn reset_udp_flows(&self) {
        if let Ok(mut ct) = self.conntrack.lock() {
            ct.reset_udp_flows();
        }
    }

    /// Increments the transport packet-injection error counter.
    pub fn record_send_error(&self) {
        self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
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
        let (data_packets_seen, last_voice_desync, remaining_tls_hello_bytes, cached_action) = {
            let Ok(mut ct) = self.conntrack.lock() else {
                self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
                return PacketVerdict::ForwardOriginal;
            };
            let st = ct.touch(key, now);
            st.data_packets_seen = st.data_packets_seen.saturating_add(1);
            st.bytes_out = st
                .bytes_out
                .saturating_add(u64::try_from(raw.len()).unwrap_or(0));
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
            (
                st.data_packets_seen,
                st.last_voice_desync,
                st.remaining_tls_hello_bytes,
                st.cached_action,
            )
        };

        // Handle continuation TCP packets of multi-segment TLS 1.3 ClientHellos (e.g. Chrome/Edge
        // post-quantum `X25519MLKEM768` > 1460B where SNI lands in TCP packet #2).
        if parsed.proto == TransportProto::Tcp && remaining_tls_hello_bytes > 0 {
            if cached_action == Some(RuleAction::Block) {
                self.stats.packets_blocked.fetch_add(1, Ordering::Relaxed);
                return PacketVerdict::Drop;
            }
            let next_remaining = remaining_tls_hello_bytes.saturating_sub(payload.len());
            if let Ok(mut ct) = self.conntrack.lock() {
                let st = ct.touch(key, now);
                st.remaining_tls_hello_bytes = next_remaining;
                if next_remaining == 0 {
                    st.desynced = true;
                }
            }
            return match apply_tcp_continuation_split(raw, &parsed, payload) {
                DesyncOutput::Emit(packets) => {
                    self.stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .packets_emitted
                        .fetch_add(u64::try_from(packets.len()).unwrap_or(0), Ordering::Relaxed);
                    PacketVerdict::Inject(packets)
                }
                DesyncOutput::Drop => PacketVerdict::Drop,
                DesyncOutput::PassThrough => {
                    self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
                    PacketVerdict::ForwardOriginal
                }
            };
        }

        // Inspect L7 protocol only on initial/undesynced payload packets.
        let l7 = match parsed.proto {
            TransportProto::Tcp => inspect_tcp_payload(payload),
            TransportProto::Udp => inspect_udp_payload(payload),
        };
        let tls_remaining_after_first = match &l7 {
            L7Inspect::TlsClientHello(tls) => tls.record_total_len.saturating_sub(payload.len()),
            _ => 0,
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
            L7Inspect::DiscordIpDiscovery | L7Inspect::StunBinding | L7Inspect::DtlsClientHello => {
                self.stats.voice_handshakes.fetch_add(1, Ordering::Relaxed);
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

        let is_voice_l7 = matches!(
            l7,
            L7Inspect::DiscordIpDiscovery | L7Inspect::StunBinding | L7Inspect::DtlsClientHello
        );
        // Flowseal `GameFilter UDP --out-range=-n2 --payload=all` equivalent: prime TSPU on the
        // first 2 outbound packets of any new Discord Voice / Roblox RakNet UDP 5-tuple (`49152+`)
        // OR any `1024+` UDP flow explicitly matched by a user `PROCESS-NAME` / `DST-PORT` bypass rule.
        let is_explicit_game_udp_rule =
            !fallback_used && action == RuleAction::Zapret2 && parsed.dst_port >= 1024;
        let is_voice_initial_raw = parsed.proto == TransportProto::Udp
            && matches!(l7, L7Inspect::Unknown)
            && (is_voice_or_game_udp_port(parsed.dst_port) || is_explicit_game_udp_rule)
            && data_packets_seen <= 2
            && policy.strategy.discord_voice_desync
            && policy.strategy.voice_method != NativeVoiceMethod::Disabled;

        let should_block = action == RuleAction::Block;
        let should_desync = if should_block {
            false
        } else if !fallback_used {
            // Explicit rule matched! `Direct` strictly bypasses desync; `Zapret2` desyncs.
            action == RuleAction::Zapret2
        } else {
            // Default fallback: either `rules.default == Zapret2` or `desync_unmatched_handshakes`
            action == RuleAction::Zapret2
                || (policy.desync_unmatched_handshakes
                    && (!matches!(l7, L7Inspect::Unknown) || is_voice_initial_raw))
        };

        if let Ok(mut ct) = self.conntrack.lock() {
            let st = ct.touch(key, now);
            st.cached_action = Some(if should_block {
                RuleAction::Block
            } else if should_desync {
                RuleAction::Zapret2
            } else {
                action
            });
            if matched_rule_id.is_some() {
                st.matched_rule_id.clone_from(&matched_rule_id);
            }
        }

        if should_block {
            self.stats.packets_blocked.fetch_add(1, Ordering::Relaxed);
            return PacketVerdict::Drop;
        }

        if !should_desync || (matches!(l7, L7Inspect::Unknown) && !is_voice_initial_raw) {
            // Fast-path non-voice/non-rule game UDP streams after packet #2 so live games
            // (e.g. CS2/Valorant on arbitrary ports >= 1024) incur zero per-packet L7 overhead.
            if parsed.proto == TransportProto::Udp
                && matches!(l7, L7Inspect::Unknown)
                && !is_voice_or_game_udp_port(parsed.dst_port)
                && data_packets_seen >= 2
                && let Ok(mut ct) = self.conntrack.lock()
            {
                let st = ct.touch(key, now);
                st.desynced = true;
            }
            self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
            return PacketVerdict::ForwardOriginal;
        }

        // Rate-limit repeated STUN keepalive decoy bursts after initial handshake packets so long
        // Discord calls stay primed on TSPU without spamming the voice server.
        if is_voice_l7
            && data_packets_seen > 6
            && let Some(prev) = last_voice_desync
            && now.saturating_duration_since(prev) < VOICE_KEEPALIVE_COOLDOWN
        {
            self.stats.packets_direct.fetch_add(1, Ordering::Relaxed);
            return PacketVerdict::ForwardOriginal;
        }

        let auto_ttl = self.suggested_auto_ttl(parsed.dst_ip);
        let desync_out = if is_voice_initial_raw {
            apply_voice_udp_desync(raw, &parsed, payload, &policy.strategy, auto_ttl)
        } else {
            apply_desync_with_ttl(raw, &parsed, &policy.strategy, auto_ttl)
        };

        match desync_out {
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
                    // On TCP, mark established immediately after ClientHello desync.
                    // On UDP, record last voice decoy time so STUN/DTLS keepalives refresh cleanly
                    // without locking out the 5-tuple while SRTP audio fast-rejects in <5ns.
                    if parsed.proto == TransportProto::Tcp {
                        if tls_remaining_after_first > 0 {
                            st.remaining_tls_hello_bytes = tls_remaining_after_first;
                            st.desynced = false;
                        } else {
                            st.remaining_tls_hello_bytes = 0;
                            st.desynced = true;
                        }
                    } else if is_voice_l7 || is_voice_initial_raw {
                        st.last_voice_desync = Some(now);
                        // For custom non-voice game UDP flows primed via an explicit rule, lock
                        // into the <5ns fast-path after packet #2 so live gameplay has zero overhead.
                        if is_explicit_game_udp_rule
                            && !is_voice_or_game_udp_port(parsed.dst_port)
                            && data_packets_seen >= 2
                        {
                            st.desynced = true;
                        }
                    }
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
                        app: Some("java.exe".to_string()),
                        ..RuleEntry::default()
                    },
                    RuleEntry {
                        id: "discord-desync".to_string(),
                        action: RuleAction::Zapret2,
                        app: Some("discord.exe".to_string()),
                        ..RuleEntry::default()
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
                    ..RuleEntry::default()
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

    #[test]
    fn discord_voice_ip_discovery_and_stun_desync_while_srtp_passes_through() {
        use crate::inspect::{build_discord_ip_discovery_payload, build_stun_binding_payload};
        use crate::packet::build_ipv4_udp_packet;

        let pipe = PacketPipeline::new(EnginePolicy::default(), Arc::new(NoopProcessResolver));
        let src = Ipv4Addr::new(192, 168, 1, 10);
        let dst = Ipv4Addr::new(66, 22, 196, 42);

        // Packet 1: Discord IP Discovery -> Inject decoys + real
        let disc = build_ipv4_udp_packet(
            src,
            dst,
            54000,
            50015,
            64,
            &build_discord_ip_discovery_payload(1),
        );
        assert!(matches!(
            pipe.process_outbound(&disc),
            PacketVerdict::Inject(_)
        ));

        // Packet 2 on SAME 5-tuple: STUN Binding Request -> must ALSO desync (not skipped!)
        let stun = build_ipv4_udp_packet(src, dst, 54000, 50015, 64, &build_stun_binding_payload());
        assert!(matches!(
            pipe.process_outbound(&stun),
            PacketVerdict::Inject(_)
        ));

        // Packet 3 on SAME 5-tuple: SRTP voice audio -> ForwardOriginal (zero jitter)
        let srtp = build_ipv4_udp_packet(src, dst, 54000, 50015, 64, &[0x80u8; 96]);
        assert_eq!(pipe.process_outbound(&srtp), PacketVerdict::ForwardOriginal);

        assert_eq!(pipe.stats_snapshot().voice_handshakes, 2);
        assert_eq!(pipe.stats_snapshot().packets_desynced, 2);

        // Fresh UDP voice 5-tuple starting immediately with raw SRTP primes packets 1..=2,
        // then passes packet 3+ straight through with zero overhead; reset_udp_flows() re-primes immediately.
        let srtp_new = build_ipv4_udp_packet(src, dst, 54099, 50020, 64, &[0x80u8; 96]);
        assert!(matches!(
            pipe.process_outbound(&srtp_new),
            PacketVerdict::Inject(_)
        ));
        assert!(matches!(
            pipe.process_outbound(&srtp_new),
            PacketVerdict::Inject(_)
        ));
        assert_eq!(
            pipe.process_outbound(&srtp_new),
            PacketVerdict::ForwardOriginal
        );
        pipe.reset_udp_flows();
        assert!(matches!(
            pipe.process_outbound(&srtp_new),
            PacketVerdict::Inject(_)
        ));
    }

    #[test]
    fn multi_segment_browser_tls_client_hello_splits_both_tcp_packets() {
        let pipe = PacketPipeline::new(EnginePolicy::default(), Arc::new(NoopProcessResolver));
        let src = Ipv4Addr::new(192, 168, 1, 10);
        let dst = Ipv4Addr::new(162, 159, 135, 232);

        // Simulate a 1700-byte Chrome ML-KEM TLS 1.3 ClientHello split across 2 TCP packets (1460 + 240)
        let mut full = build_tls_client_hello("discord.com");
        let extra = 1700usize.saturating_sub(full.len());
        let orig_rec_len = u16::from_be_bytes([full[3], full[4]]) as usize;
        let new_rec_len = u16::try_from(orig_rec_len + extra).unwrap_or(u16::MAX);
        full[3..5].copy_from_slice(&new_rec_len.to_be_bytes());
        full.resize(1700, 0x42);

        let pkt1 = build_ipv4_tcp_packet(
            src,
            dst,
            55100,
            443,
            1000,
            1,
            tcp_flags::ACK,
            64,
            &full[..1460],
        );
        let pkt2 = build_ipv4_tcp_packet(
            src,
            dst,
            55100,
            443,
            1000 + 1460,
            1,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &full[1460..],
        );
        let pkt3_app = build_ipv4_tcp_packet(
            src,
            dst,
            55100,
            443,
            1000 + 1700,
            1,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &[0x17, 0x03, 0x03, 0x00, 0x10, 0xAA, 0xBB, 0xCC],
        );

        assert!(matches!(
            pipe.process_outbound(&pkt1),
            PacketVerdict::Inject(_)
        ));
        // Packet 2 (continuation containing SNI in Chrome ML-KEM) MUST also be split!
        match pipe.process_outbound(&pkt2) {
            PacketVerdict::Inject(segs) => assert!(segs.len() >= 3),
            other => panic!("expected continuation split for pkt2, got {other:?}"),
        }
        // Packet 3 (post-handshake application data) MUST fast-path unchanged!
        assert_eq!(
            pipe.process_outbound(&pkt3_app),
            PacketVerdict::ForwardOriginal
        );
    }

    #[test]
    fn process_name_game_rule_primes_first_two_udp_packets_and_forwards_unmatched_games() {
        use crate::packet::build_ipv4_udp_packet;

        let mut proc_map = HashMap::new();
        proc_map.insert(60101, "robloxplayerbeta.exe".to_string());
        proc_map.insert(60102, "cs2.exe".to_string());

        let policy = EnginePolicy {
            rules: RulesConfig {
                default: RuleAction::Direct,
                entries: vec![RuleEntry {
                    id: "roblox-bypass".to_string(),
                    action: RuleAction::Zapret2,
                    app: Some("RobloxPlayerBeta.exe".to_string()),
                    ..RuleEntry::default()
                }],
            },
            strategy: DesyncStrategy::default(),
            desync_unmatched_handshakes: true,
        };
        let pipe = PacketPipeline::new(policy, Arc::new(MapProcessResolver(proc_map)));
        let src = Ipv4Addr::new(192, 168, 1, 10);
        let dst = Ipv4Addr::new(128, 116, 44, 10);
        let raknet_open = [0x05u8, 0x00, 0xFF, 0xFF, 0x00, 0xFE, 0xFE, 0xFE, 0xFE, 0xFD];

        // Roblox on custom UDP port 27015 (below 49152): packets 1..=2 primed, packet 3+ fast-path
        let roblox_pkt = build_ipv4_udp_packet(src, dst, 60101, 27015, 64, &raknet_open);
        assert!(matches!(
            pipe.process_outbound(&roblox_pkt),
            PacketVerdict::Inject(_)
        ));
        assert!(matches!(
            pipe.process_outbound(&roblox_pkt),
            PacketVerdict::Inject(_)
        ));
        assert_eq!(
            pipe.process_outbound(&roblox_pkt),
            PacketVerdict::ForwardOriginal
        );

        // Unmatched game (cs2.exe) on UDP 27015 MUST pass straight through with zero desync!
        let cs2_pkt = build_ipv4_udp_packet(src, dst, 60102, 27015, 64, &raknet_open);
        assert_eq!(
            pipe.process_outbound(&cs2_pkt),
            PacketVerdict::ForwardOriginal
        );

        // Roblox on default RakNet port 49200 works even without a custom rule
        let raknet_high = build_ipv4_udp_packet(src, dst, 60102, 49200, 64, &raknet_open);
        assert!(matches!(
            pipe.process_outbound(&raknet_high),
            PacketVerdict::Inject(_)
        ));
    }

    #[test]
    fn autottl_calibrates_from_inbound_syn_ack_and_catches_discord_voice_on_any_udp_port() {
        use crate::inspect::build_discord_ip_discovery_payload;
        use crate::packet::build_ipv4_udp_packet;

        let pipe = PacketPipeline::new(EnginePolicy::default(), Arc::new(NoopProcessResolver));
        let client_ip = Ipv4Addr::new(192, 168, 1, 10);
        let discord_tcp = Ipv4Addr::new(162, 159, 135, 232);
        let discord_voice = Ipv4Addr::new(104, 29, 134, 114);

        // Inbound SYN-ACK from discord_tcp with TTL=53 (Linux initial 64 -> 11 hops -> safe TTL 8)
        let syn_ack = build_ipv4_tcp_packet(
            discord_tcp,
            client_ip,
            443,
            51234,
            9000,
            1001,
            tcp_flags::SYN | tcp_flags::ACK,
            53,
            &[],
        );
        pipe.observe_inbound_syn_ack(&syn_ack);
        assert_eq!(pipe.suggested_auto_ttl(IpAddr::V4(discord_tcp)), Some(8));
        // Rolling default also calibrates UDP voice destination `104.29.134.114`
        assert_eq!(pipe.suggested_auto_ttl(IpAddr::V4(discord_voice)), Some(8));

        // Outbound TLS ClientHello to discord_tcp uses calibrated AutoTTL = 8 (not hardcoded 5!)
        let hello = build_tls_client_hello("discord.com");
        let tcp_hello = build_ipv4_tcp_packet(
            client_ip,
            discord_tcp,
            51234,
            443,
            1001,
            9001,
            tcp_flags::PSH | tcp_flags::ACK,
            128,
            &hello,
        );
        match pipe.process_outbound(&tcp_hello) {
            PacketVerdict::Inject(segs) => {
                assert!(segs.len() >= 8);
                assert_eq!(
                    segs[0][8], 8,
                    "AutoTTL fake TCP decoy must use calibrated TTL=8"
                );
                assert!(
                    segs[0].len() >= 517,
                    "fake TLS decoy must be realistic 517B+"
                );
            }
            other => panic!("expected Inject, got {other:?}"),
        }

        // Discord Voice IP Discovery on non-standard UDP port 31415 (outside 19294..19344 & 49152+)
        // MUST still be detected by L7 signature and desynced!
        let disc_payload = build_discord_ip_discovery_payload(0x1234_5678);
        let voice_pkt =
            build_ipv4_udp_packet(client_ip, discord_voice, 55000, 31415, 128, &disc_payload);
        match pipe.process_outbound(&voice_pkt) {
            PacketVerdict::Inject(pkts) => {
                assert!(pkts.len() >= 8);
                assert!(
                    (7..=9).contains(&pkts[0][8]),
                    "AutoTtlSweep voice decoy should calibrate around TTL 8"
                );
            }
            other => panic!("expected Inject for Discord Voice on port 31415, got {other:?}"),
        }
    }
}
