//! `NexusEngineAdapter` implementing `nexus_backend::BackendAdapter` with atomic hot-reload,
//! real `MatchField::App` capability, and pluggable `PacketTransport` (live WinDivert or mock).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use async_trait::async_trait;
use nexus_backend::{BackendAdapter, BackendHealthReport, ReconcileOutcome, ReloadOutcome};
use nexus_config::{ConfigSnapshot, RuleAction, RulesConfig};
use nexus_types::{
    BackendCapabilities, BackendId, BackendStatus, BackendTrustStatus, MatchField, NexusError,
    ReloadScope, RoutingMode,
};

use crate::desync::DesyncStrategy;
use crate::pipeline::{
    EnginePolicy, EngineStatsSnapshot, PacketPipeline, PacketVerdict, ProcessResolver,
};

/// Opaque per-packet capture address metadata carried between `recv` and `send`.
#[derive(Debug, Clone)]
pub struct PacketAddress {
    /// Raw opaque bytes (e.g. `WINDIVERT_ADDRESS` 80-byte struct on Windows).
    pub raw: Vec<u8>,
}

/// Captured outbound IP packet plus its capture-layer address metadata.
#[derive(Debug, Clone)]
pub struct CapturedPacket {
    pub bytes: Vec<u8>,
    pub addr: PacketAddress,
}

/// Active capture handle produced by `PacketTransport::open`.
pub trait CaptureSession: Send {
    /// Returns a thread-safe callback that unblocks `recv()` immediately on stop.
    fn shutdown_handle(&self) -> Arc<dyn Fn() + Send + Sync>;
    /// Receives the next outbound packet. Returns `Ok(None)` cleanly on shutdown/cancel.
    fn recv(&mut self) -> Result<Option<CapturedPacket>, NexusError>;
    /// Injects a packet back into the OS network stack with `addr`.
    /// When `modified` is `true`, the transport marks checksums as already computed (`Impostor` +
    /// `IP/TCP/UDPChecksum`) so NIC checksum offload never overwrites crafted or decoy checksums.
    fn send(
        &mut self,
        packet: &[u8],
        addr: &PacketAddress,
        modified: bool,
    ) -> Result<(), NexusError>;
    /// Closes the underlying capture handle after the worker exits.
    fn shutdown(&self);
}

/// Factory opening a live or mock packet capture session (e.g. `WinDivertTransport`).
pub trait PacketTransport: Send + Sync + std::fmt::Debug {
    /// Whether the underlying driver/DLL is present and SHA256-verified.
    fn trust_status(&self) -> (BackendTrustStatus, bool, Option<String>);
    /// Opens a packet capture session for `filter` (e.g. outbound TCP/UDP filter string).
    fn open(&self, filter: &str) -> Result<Box<dyn CaptureSession>, NexusError>;
}

/// Default WinDivert capture filter:
/// - Outbound HTTP/HTTPS + Discord Media TCP ports (`80, 443, 2053, 2083, 2087, 2096, 8443`)
/// - Outbound QUIC (`UDP 443`) + full high UDP (`>= 1024`, payload `>= 20B`) so 100% of Discord
///   Voice / WebRTC STUN / DTLS servers on ANY port are intercepted, while SRTP & unmatched game
///   streams fast-path in <5ns.
/// - Inbound TCP SYN-ACK (read-only, forwarded unchanged) to calibrate `AutoTTL` hop distance.
pub const DEFAULT_CAPTURE_FILTER: &str = "!impostor and !loopback and ((outbound and (((tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443) and tcp.PayloadLength > 0) or udp.DstPort == 443 or (udp.DstPort >= 1024 and udp.PayloadLength >= 20))) or (inbound and tcp.Syn and tcp.Ack))";

/// Maximum number of explicit custom `DST-PORT` clauses appended to a dynamic WinDivert filter.
const MAX_DYNAMIC_FILTER_PORTS: usize = 32;

const BASE_TCP_PORTS: [u16; 7] = [80, 443, 2053, 2083, 2087, 2096, 8443];

/// Dynamically constructs the WinDivert capture filter from the active rule set:
/// - Always captures standard web/TLS, QUIC (`UDP 443`), full Discord Voice / WebRTC / game UDP
///   (`>= 1024`, `PayloadLength >= 20`), and read-only inbound TCP SYN-ACK for `AutoTTL`.
/// - When explicit `DST-PORT` rules exist with action `Zapret2` or `Block`, includes their TCP
///   and low UDP (`< 1024`) ports directly in the capture expression (deduplicated, bounded).
#[must_use]
pub fn build_capture_filter(rules: &RulesConfig) -> String {
    let has_active_app_rule = rules.entries.iter().any(|r| {
        (r.app.is_some()
            || r.protocol
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case("udp") && r.port.is_none()))
            && matches!(r.action, RuleAction::Zapret2 | RuleAction::Block)
    });

    let mut extra_ports = BTreeSet::new();
    for entry in &rules.entries {
        if let Some(port) = entry.port
            && matches!(entry.action, RuleAction::Zapret2 | RuleAction::Block)
        {
            extra_ports.insert(port);
            if extra_ports.len() >= MAX_DYNAMIC_FILTER_PORTS {
                break;
            }
        }
    }

    if !has_active_app_rule && extra_ports.is_empty() {
        return DEFAULT_CAPTURE_FILTER.to_string();
    }

    let mut tcp_ports: Vec<u16> = BASE_TCP_PORTS.to_vec();
    for &port in &extra_ports {
        if !tcp_ports.contains(&port) {
            tcp_ports.push(port);
        }
    }
    let tcp_expr = tcp_ports
        .iter()
        .map(|p| format!("tcp.DstPort == {p}"))
        .collect::<Vec<_>>()
        .join(" or ");

    let mut clauses = vec![format!("(({tcp_expr}) and tcp.PayloadLength > 0)")];
    clauses.push("udp.DstPort == 443".to_string());

    if has_active_app_rule {
        clauses.push("udp.DstPort >= 1024".to_string());
    } else {
        clauses.push("(udp.DstPort >= 1024 and udp.PayloadLength >= 20)".to_string());
    }

    for port in extra_ports {
        let already_udp = port == 443 || port >= 1024;
        if !already_udp {
            clauses.push(format!("udp.DstPort == {port}"));
        }
    }

    format!(
        "!impostor and !loopback and ((outbound and ({})) or (inbound and tcp.Syn and tcp.Ack))",
        clauses.join(" or ")
    )
}

struct RunningHandle {
    stop_flag: Arc<AtomicBool>,
    shutdown_fn: Arc<dyn Fn() + Send + Sync>,
    worker: Option<JoinHandle<()>>,
    last_worker_error: Arc<Mutex<Option<String>>>,
    active_filter: String,
}

/// Built-in native Rust DPI-bypass engine implementing `BackendAdapter`.
pub struct NexusEngineAdapter {
    version: String,
    transport: Arc<dyn PacketTransport>,
    pipeline: Arc<PacketPipeline>,
    running: Mutex<Option<RunningHandle>>,
}

impl std::fmt::Debug for NexusEngineAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NexusEngineAdapter")
            .field("version", &self.version)
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl NexusEngineAdapter {
    #[must_use]
    pub fn new(
        transport: Arc<dyn PacketTransport>,
        process_resolver: Arc<dyn ProcessResolver>,
        initial_strategy: DesyncStrategy,
    ) -> Self {
        let pipeline = Arc::new(PacketPipeline::new(
            EnginePolicy {
                strategy: initial_strategy,
                ..EnginePolicy::default()
            },
            process_resolver,
        ));
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            transport,
            pipeline,
            running: Mutex::new(None),
        }
    }

    /// Updates only the active DPI desync strategy atomically without restarting the engine,
    /// and resets tracked UDP flows so live Discord Voice calls immediately re-prime.
    pub fn set_strategy(&self, strategy: DesyncStrategy) {
        let current = self.pipeline.current_policy();
        self.pipeline.update_policy(EnginePolicy {
            rules: current.rules.clone(),
            strategy,
            desync_unmatched_handshakes: current.desync_unmatched_handshakes,
        });
        self.pipeline.reset_udp_flows();
    }

    /// Returns the currently active desync strategy.
    #[must_use]
    pub fn current_strategy(&self) -> DesyncStrategy {
        self.pipeline.current_policy().strategy.clone()
    }

    /// Returns live telemetry counters for UI / API inspection.
    #[must_use]
    pub fn stats_snapshot(&self) -> EngineStatsSnapshot {
        self.pipeline.stats_snapshot()
    }

    /// Returns direct reference to the pure-Rust `PacketPipeline` (e.g. for offline Packet Lab tests).
    #[must_use]
    pub fn pipeline(&self) -> &Arc<PacketPipeline> {
        &self.pipeline
    }

    fn open_and_spawn(&self, filter: &str) -> Result<RunningHandle, NexusError> {
        let mut session = self.transport.open(filter)?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_worker = Arc::clone(&stop_flag);
        let pipeline = Arc::clone(&self.pipeline);
        let last_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let last_err_worker = Arc::clone(&last_err);
        let shutdown_fn = session.shutdown_handle();

        let worker = std::thread::Builder::new()
            .name("nexus-engine-dataplane".to_string())
            .spawn(move || {
                while !stop_worker.load(Ordering::Acquire) {
                    match session.recv() {
                        Ok(Some(captured)) => {
                            // WinDivert 2.2 WINDIVERT_ADDRESS is 80 bytes; byte 10 bit 1 (`0x02`) is `Outbound`.
                            // Inbound SYN-ACK packets calibrate AutoTTL read-only and are always forwarded unchanged.
                            let is_inbound = captured.addr.raw.len() >= 80
                                && (captured.addr.raw[10] & 0x02) == 0;
                            if is_inbound {
                                pipeline.observe_inbound_syn_ack(&captured.bytes);
                                if session
                                    .send(&captured.bytes, &captured.addr, false)
                                    .is_err()
                                {
                                    pipeline.record_send_error();
                                }
                                continue;
                            }
                            match pipeline.process_outbound(&captured.bytes) {
                                PacketVerdict::ForwardOriginal => {
                                    if session
                                        .send(&captured.bytes, &captured.addr, false)
                                        .is_err()
                                    {
                                        pipeline.record_send_error();
                                    }
                                }
                                PacketVerdict::Drop => {}
                                PacketVerdict::Inject(packets) => {
                                    for pkt in packets {
                                        if session.send(&pkt, &captured.addr, true).is_err() {
                                            pipeline.record_send_error();
                                        }
                                    }
                                }
                            }
                        }
                        Ok(None) => {
                            if stop_worker.load(Ordering::Acquire) {
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(err) => {
                            if !stop_worker.load(Ordering::Acquire)
                                && let Ok(mut guard) = last_err_worker.lock()
                            {
                                *guard = Some(err.to_string());
                            }
                            break;
                        }
                    }
                }
                session.shutdown();
            })
            .map_err(|err| {
                NexusError::Internal(format!("failed to spawn nexus-engine worker thread: {err}"))
            })?;

        Ok(RunningHandle {
            stop_flag,
            shutdown_fn,
            worker: Some(worker),
            last_worker_error: last_err,
            active_filter: filter.to_string(),
        })
    }

    fn stop_sync(&self) {
        let handle = self.running.lock().ok().and_then(|mut g| g.take());
        if let Some(mut h) = handle {
            h.stop_flag.store(true, Ordering::SeqCst);
            (h.shutdown_fn)();
            if let Some(join) = h.worker.take() {
                let _ = join.join();
            }
        }
        self.pipeline.clear_conntrack();
    }
}

impl Drop for NexusEngineAdapter {
    fn drop(&mut self) {
        self.stop_sync();
    }
}

#[async_trait]
impl BackendAdapter for NexusEngineAdapter {
    fn id(&self) -> BackendId {
        BackendId::NexusEngine
    }

    fn version(&self) -> Option<String> {
        Some(self.version.clone())
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            platform: "windows-x64".to_string(),
            match_fields: vec![
                MatchField::Domain,
                MatchField::IpCidr,
                MatchField::Port,
                MatchField::Protocol,
                MatchField::L7,
                MatchField::App,
            ],
            routing_modes: vec![RoutingMode::PacketDesync, RoutingMode::Direct],
            reload_scope: ReloadScope::Atomic,
            stats_available: true,
            requires_elevation: true,
        }
    }

    fn status(&self) -> BackendStatus {
        let (trust, available, reason) = self.transport.trust_status();
        BackendStatus {
            id: BackendId::NexusEngine,
            version: Some(self.version.clone()),
            trust,
            available,
            reason,
        }
    }

    async fn validate(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
        let (trust, available, reason) = self.transport.trust_status();
        if !available || trust != BackendTrustStatus::Verified {
            return Err(NexusError::BackendUnavailable(reason.unwrap_or_else(
                || "WinDivert transport is not verified or unavailable".to_string(),
            )));
        }
        Ok(())
    }

    async fn prepare(&self, snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
        let current = self.pipeline.current_policy();
        self.pipeline.update_policy(EnginePolicy {
            rules: snapshot.config.rules.clone(),
            strategy: current.strategy.clone(),
            desync_unmatched_handshakes: current.desync_unmatched_handshakes,
        });
        Ok(())
    }

    async fn start(&self, snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
        self.validate(snapshot).await?;
        self.prepare(snapshot).await?;
        self.stop_sync();

        let filter = build_capture_filter(&snapshot.config.rules);
        let handle = self.open_and_spawn(&filter)?;
        let mut guard = self
            .running
            .lock()
            .map_err(|_| NexusError::Internal("nexus-engine lock poisoned".to_string()))?;
        *guard = Some(handle);
        Ok(())
    }

    async fn health(&self) -> Result<BackendHealthReport, NexusError> {
        let guard = self
            .running
            .lock()
            .map_err(|_| NexusError::Internal("nexus-engine lock poisoned".to_string()))?;
        let Some(ref handle) = *guard else {
            return Ok(BackendHealthReport {
                alive: false,
                degraded: false,
                evidence: "nexus-engine is stopped".to_string(),
                exit_code: None,
            });
        };
        let worker_err = handle.last_worker_error.lock().ok().and_then(|g| g.clone());
        let finished = handle
            .worker
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished);
        let stats = self.pipeline.stats_snapshot();
        if finished || worker_err.is_some() {
            return Ok(BackendHealthReport {
                alive: false,
                degraded: true,
                evidence: worker_err
                    .unwrap_or_else(|| "nexus-engine worker exited unexpectedly".to_string()),
                exit_code: Some(1),
            });
        }
        Ok(BackendHealthReport {
            alive: true,
            degraded: false,
            evidence: format!(
                "native Rust engine active (strategy='{}', packets={}, desynced={}, voice={}, send_errors={}, flows={})",
                self.current_strategy().name,
                stats.packets_total,
                stats.packets_desynced,
                stats.voice_handshakes,
                stats.send_errors,
                stats.active_flows
            ),
            exit_code: None,
        })
    }

    async fn stop(&self) -> Result<(), NexusError> {
        self.stop_sync();
        Ok(())
    }

    async fn reconcile(&self) -> Result<ReconcileOutcome, NexusError> {
        self.stop_sync();
        Ok(ReconcileOutcome::Clean)
    }

    async fn reload(&self, snapshot: &ConfigSnapshot) -> Result<ReloadOutcome, NexusError> {
        self.prepare(snapshot).await?;
        let desired_filter = build_capture_filter(&snapshot.config.rules);
        let needs_reopen = {
            let guard = self
                .running
                .lock()
                .map_err(|_| NexusError::Internal("nexus-engine lock poisoned".to_string()))?;
            guard
                .as_ref()
                .is_some_and(|h| h.active_filter != desired_filter)
        };
        if needs_reopen {
            self.stop_sync();
            let handle = self.open_and_spawn(&desired_filter)?;
            let mut guard = self
                .running
                .lock()
                .map_err(|_| NexusError::Internal("nexus-engine lock poisoned".to_string()))?;
            *guard = Some(handle);
        }
        Ok(ReloadOutcome::AppliedAtomically)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;

    use nexus_config::NexusConfig;

    use super::*;
    use crate::inspect::build_tls_client_hello;
    use crate::packet::{build_ipv4_tcp_packet, tcp_flags};
    use crate::pipeline::NoopProcessResolver;

    #[derive(Debug)]
    struct MockTransport {
        incoming: Arc<Mutex<VecDeque<CapturedPacket>>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        opened_filters: Arc<Mutex<Vec<String>>>,
    }

    struct MockSession {
        incoming: Arc<Mutex<VecDeque<CapturedPacket>>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl CaptureSession for MockSession {
        fn shutdown_handle(&self) -> Arc<dyn Fn() + Send + Sync> {
            Arc::new(|| {})
        }

        fn recv(&mut self) -> Result<Option<CapturedPacket>, NexusError> {
            let pkt = self.incoming.lock().ok().and_then(|mut q| q.pop_front());
            Ok(pkt)
        }

        fn send(
            &mut self,
            packet: &[u8],
            _addr: &PacketAddress,
            _modified: bool,
        ) -> Result<(), NexusError> {
            if let Ok(mut out) = self.sent.lock() {
                out.push(packet.to_vec());
            }
            Ok(())
        }

        fn shutdown(&self) {}
    }

    impl PacketTransport for MockTransport {
        fn trust_status(&self) -> (BackendTrustStatus, bool, Option<String>) {
            (BackendTrustStatus::Verified, true, None)
        }

        fn open(&self, filter: &str) -> Result<Box<dyn CaptureSession>, NexusError> {
            if let Ok(mut filters) = self.opened_filters.lock() {
                filters.push(filter.to_string());
            }
            Ok(Box::new(MockSession {
                incoming: Arc::clone(&self.incoming),
                sent: Arc::clone(&self.sent),
            }))
        }
    }

    #[tokio::test]
    async fn adapter_lifecycle_desyncs_and_supports_atomic_reload() {
        let hello = build_tls_client_hello("www.youtube.com");
        let pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(142, 250, 74, 46),
            54321,
            443,
            1000,
            1,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &hello,
        );
        let syn_ack = build_ipv4_tcp_packet(
            Ipv4Addr::new(142, 250, 74, 46),
            Ipv4Addr::new(192, 168, 1, 10),
            443,
            54321,
            9000,
            1000,
            tcp_flags::SYN | tcp_flags::ACK,
            55, // 64 - 55 = 9 hops -> AutoTTL = 7
            &[],
        );
        let inbound_addr = PacketAddress { raw: vec![0u8; 80] }; // bit 1 = 0 (Inbound)
        let mut outbound_raw = vec![0u8; 80];
        outbound_raw[10] = 0x02; // bit 1 = 1 (Outbound)
        let outbound_addr = PacketAddress { raw: outbound_raw };
        let incoming = Arc::new(Mutex::new(VecDeque::from([
            CapturedPacket {
                bytes: syn_ack,
                addr: inbound_addr,
            },
            CapturedPacket {
                bytes: pkt,
                addr: outbound_addr,
            },
        ])));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let opened_filters = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(MockTransport {
            incoming,
            sent: Arc::clone(&sent),
            opened_filters: Arc::clone(&opened_filters),
        });

        let adapter = NexusEngineAdapter::new(
            transport,
            Arc::new(NoopProcessResolver),
            DesyncStrategy::default(),
        );
        assert_eq!(adapter.id(), BackendId::NexusEngine);
        assert!(adapter.capabilities().supports_match_field(MatchField::App));
        assert_eq!(adapter.capabilities().reload_scope, ReloadScope::Atomic);

        let snap = ConfigSnapshot {
            revision: 1,
            config: NexusConfig::default(),
            sha256: "0".repeat(64),
        };
        adapter
            .start(&snap)
            .await
            .unwrap_or_else(|e| panic!("start failed: {e}"));

        // Wait briefly for worker thread to process the queued TLS ClientHello.
        for _ in 0..40 {
            if adapter.stats_snapshot().packets_desynced >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let health = adapter
            .health()
            .await
            .unwrap_or_else(|e| panic!("health failed: {e}"));
        assert!(health.alive);
        assert_eq!(adapter.stats_snapshot().packets_desynced, 1);
        let emitted_len = sent.lock().map_or(0, |v| v.len());
        assert!(emitted_len >= 2);

        // Atomic reload must succeed without restart
        let reload = adapter
            .reload(&snap)
            .await
            .unwrap_or_else(|e| panic!("reload failed: {e}"));
        assert_eq!(reload, ReloadOutcome::AppliedAtomically);

        adapter
            .stop()
            .await
            .unwrap_or_else(|e| panic!("stop failed: {e}"));
        let stopped_health = adapter
            .health()
            .await
            .unwrap_or_else(|e| panic!("health failed: {e}"));
        assert!(!stopped_health.alive);
    }

    #[test]
    fn capture_filter_covers_roblox_and_expands_for_app_and_port_rules() {
        use nexus_config::RuleEntry;

        let default_filter = build_capture_filter(&RulesConfig::default());
        assert!(default_filter.contains("udp.DstPort >= 1024 and udp.PayloadLength >= 20"));
        assert!(default_filter.contains("inbound and tcp.Syn and tcp.Ack"));

        // Direct PROCESS-NAME rule must NOT change the default capture filter.
        let direct_only = RulesConfig {
            default: RuleAction::Direct,
            entries: vec![RuleEntry {
                id: "cs2-direct".to_string(),
                action: RuleAction::Direct,
                app: Some("cs2.exe".to_string()),
                ..RuleEntry::default()
            }],
        };
        assert_eq!(build_capture_filter(&direct_only), DEFAULT_CAPTURE_FILTER);

        // Active PROCESS-NAME bypass rule widens UDP to >= 1024 (all sizes), and explicit DST-PORT adds port.
        let game_rules = RulesConfig {
            default: RuleAction::Direct,
            entries: vec![
                RuleEntry {
                    id: "roblox-bypass".to_string(),
                    action: RuleAction::Zapret2,
                    app: Some("RobloxPlayerBeta.exe".to_string()),
                    ..RuleEntry::default()
                },
                RuleEntry {
                    id: "custom-port".to_string(),
                    action: RuleAction::Zapret2,
                    port: Some(7777),
                    ..RuleEntry::default()
                },
            ],
        };
        let dynamic = build_capture_filter(&game_rules);
        assert!(dynamic.contains("udp.DstPort >= 1024"));
        assert!(dynamic.contains("tcp.DstPort == 7777"));
    }

    #[tokio::test]
    async fn reload_reopens_capture_session_when_game_rule_widens_filter() {
        use nexus_config::RuleEntry;

        let opened_filters = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(MockTransport {
            incoming: Arc::new(Mutex::new(VecDeque::new())),
            sent: Arc::new(Mutex::new(Vec::new())),
            opened_filters: Arc::clone(&opened_filters),
        });
        let adapter = NexusEngineAdapter::new(
            transport,
            Arc::new(NoopProcessResolver),
            DesyncStrategy::default(),
        );
        let snap1 = ConfigSnapshot {
            revision: 1,
            config: NexusConfig::default(),
            sha256: "0".repeat(64),
        };
        adapter
            .start(&snap1)
            .await
            .unwrap_or_else(|e| panic!("start failed: {e}"));

        // Reload with identical filter -> no reopen (stays at 1 open)
        adapter
            .reload(&snap1)
            .await
            .unwrap_or_else(|e| panic!("reload 1 failed: {e}"));
        assert_eq!(opened_filters.lock().map_or(0, |f| f.len()), 1);

        // Reload after adding PROCESS-NAME bypass rule -> reopens capture with widened UDP >= 1024
        let mut cfg2 = NexusConfig::default();
        cfg2.rules.entries.push(RuleEntry {
            id: "roblox".to_string(),
            action: RuleAction::Zapret2,
            app: Some("RobloxPlayerBeta.exe".to_string()),
            ..RuleEntry::default()
        });
        let snap2 = ConfigSnapshot {
            revision: 2,
            config: cfg2,
            sha256: "1".repeat(64),
        };
        adapter
            .reload(&snap2)
            .await
            .unwrap_or_else(|e| panic!("reload 2 failed: {e}"));

        let filters = opened_filters
            .lock()
            .map_or_else(|_| Vec::new(), |f| f.clone());
        assert_eq!(filters.len(), 2);
        assert!(filters[0].contains("udp.DstPort >= 1024 and udp.PayloadLength >= 20"));
        assert!(filters[1].contains("or udp.DstPort >= 1024)"));

        adapter
            .stop()
            .await
            .unwrap_or_else(|e| panic!("stop failed: {e}"));
    }
}
