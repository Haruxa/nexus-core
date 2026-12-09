//! `NexusEngineAdapter` implementing `nexus_backend::BackendAdapter` with atomic hot-reload,
//! real `MatchField::App` capability, and pluggable `PacketTransport` (live WinDivert or mock).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use async_trait::async_trait;
use nexus_backend::{BackendAdapter, BackendHealthReport, ReconcileOutcome, ReloadOutcome};
use nexus_config::ConfigSnapshot;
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

/// Default WinDivert capture filter targeting HTTP/HTTPS, Discord Media TCP ports
/// (`2053, 2083, 2087, 2096, 8443`), QUIC (`UDP 443`), and the full Discord Voice / WebRTC UDP
/// ranges (`3478`, `19294..=19344`, `50000..=65535`). Prepends `!impostor` (matching `zapret2`)
/// to prevent re-capture loops with other WFP callouts; SRTP audio fast-rejects in <5ns.
pub const DEFAULT_CAPTURE_FILTER: &str = "!impostor and outbound and !loopback and (((tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443) and tcp.PayloadLength > 0) or udp.DstPort == 443 or udp.DstPort == 3478 or (udp.DstPort >= 19294 and udp.DstPort <= 19344) or udp.DstPort >= 50000)";

struct RunningHandle {
    stop_flag: Arc<AtomicBool>,
    shutdown_fn: Arc<dyn Fn() + Send + Sync>,
    worker: Option<JoinHandle<()>>,
    last_worker_error: Arc<Mutex<Option<String>>>,
}

/// Built-in native Rust DPI-bypass engine implementing `BackendAdapter`.
pub struct NexusEngineAdapter {
    version: String,
    transport: Arc<dyn PacketTransport>,
    pipeline: Arc<PacketPipeline>,
    capture_filter: String,
    running: Mutex<Option<RunningHandle>>,
}

impl std::fmt::Debug for NexusEngineAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NexusEngineAdapter")
            .field("version", &self.version)
            .field("transport", &self.transport)
            .field("capture_filter", &self.capture_filter)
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
            capture_filter: DEFAULT_CAPTURE_FILTER.to_string(),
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

        let mut session = self.transport.open(&self.capture_filter)?;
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
                        Ok(Some(captured)) => match pipeline.process_outbound(&captured.bytes) {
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
                        },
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

        let mut guard = self
            .running
            .lock()
            .map_err(|_| NexusError::Internal("nexus-engine lock poisoned".to_string()))?;
        *guard = Some(RunningHandle {
            stop_flag,
            shutdown_fn,
            worker: Some(worker),
            last_worker_error: last_err,
        });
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

        fn open(&self, _filter: &str) -> Result<Box<dyn CaptureSession>, NexusError> {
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
        let incoming = Arc::new(Mutex::new(VecDeque::from([CapturedPacket {
            bytes: pkt,
            addr: PacketAddress { raw: vec![0; 16] },
        }])));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(MockTransport {
            incoming,
            sent: Arc::clone(&sent),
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
}
