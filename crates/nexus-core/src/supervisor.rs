use std::sync::Arc;
use std::time::Duration;

use nexus_backend::{BackendAdapter, BackendHealthReport, BackendRegistry, ReconcileOutcome};
use nexus_config::ConfigSnapshot;
use nexus_types::{
    BackendId, BackendTrustStatus, ConfigRevision, CoreState, EventKind, NexusError, OperationId,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Mutex, RwLock, watch};

use crate::events::EventBus;

/// Configurable timeouts for supervisor lifecycle operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorTimeouts {
    pub start: Duration,
    pub stop: Duration,
    pub health: Duration,
}

impl Default for SupervisorTimeouts {
    fn default() -> Self {
        Self {
            start: Duration::from_secs(10),
            stop: Duration::from_secs(5),
            health: Duration::from_secs(3),
        }
    }
}

/// Cooperative cancellation signal passed into long-running supervisor operations.
#[derive(Debug, Clone)]
pub struct CancelSignal {
    tx: watch::Sender<bool>,
}

impl CancelSignal {
    #[must_use]
    pub fn new() -> Self {
        let (tx, _) = watch::channel(false);
        Self { tx }
    }

    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    pub async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

impl Default for CancelSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// Point-in-time read-only status snapshot of the supervisor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorSnapshot {
    pub state: CoreState,
    pub active_backend: Option<BackendId>,
    pub active_revision: Option<ConfigRevision>,
    pub last_error: Option<String>,
    pub last_health: Option<BackendHealthReport>,
}

#[derive(Debug)]
struct InnerState {
    state: CoreState,
    active_backend: Option<BackendId>,
    active_revision: Option<ConfigRevision>,
    last_error: Option<String>,
    last_health: Option<BackendHealthReport>,
}

/// Control-plane supervisor managing backend lifecycle, state transitions, and events.
pub struct Supervisor {
    registry: Arc<BackendRegistry>,
    events: Arc<EventBus>,
    timeouts: SupervisorTimeouts,
    inner: RwLock<InnerState>,
    op_lock: Mutex<()>,
}

impl std::fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Supervisor")
            .field("registry", &self.registry)
            .field("timeouts", &self.timeouts)
            .finish_non_exhaustive()
    }
}

impl Supervisor {
    #[must_use]
    pub fn new(
        registry: Arc<BackendRegistry>,
        events: Arc<EventBus>,
        timeouts: SupervisorTimeouts,
    ) -> Self {
        Self {
            registry,
            events,
            timeouts,
            inner: RwLock::new(InnerState {
                state: CoreState::Stopped,
                active_backend: None,
                active_revision: None,
                last_error: None,
                last_health: None,
            }),
            op_lock: Mutex::new(()),
        }
    }

    #[must_use]
    pub fn events(&self) -> &Arc<EventBus> {
        &self.events
    }

    pub async fn snapshot(&self) -> SupervisorSnapshot {
        let guard = self.inner.read().await;
        SupervisorSnapshot {
            state: guard.state,
            active_backend: guard.active_backend,
            active_revision: guard.active_revision,
            last_error: guard.last_error.clone(),
            last_health: guard.last_health.clone(),
        }
    }

    /// Starts the requested backend with a validated `ConfigSnapshot`.
    ///
    /// Enforces:
    /// - Rejects duplicate start while `Starting` or `Running` (`NexusError::Conflict`).
    /// - Rejects unverified / unavailable backends before transitioning to `Running`.
    /// - Enforces bounded timeout and cooperative cancellation with cleanup/reconcile.
    pub async fn start(
        &self,
        backend_id: BackendId,
        snapshot: &ConfigSnapshot,
        cancel: CancelSignal,
    ) -> Result<OperationId, NexusError> {
        let op_id = OperationId::new();

        // Fast-path duplicate start rejection before acquiring operation lock so callers
        // waiting on a slow start immediately receive Conflict instead of queuing a second start.
        {
            let guard = self.inner.read().await;
            if matches!(
                guard.state,
                CoreState::Starting | CoreState::Running | CoreState::Degraded
            ) {
                return Err(NexusError::Conflict(format!(
                    "cannot start backend {backend_id:?} while core state is {:?}",
                    guard.state
                )));
            }
        }

        let _op_guard = self.op_lock.lock().await;

        // Re-check state after acquiring the lock.
        {
            let guard = self.inner.read().await;
            if !guard.state.can_transition_to(CoreState::Starting) {
                return Err(NexusError::Conflict(format!(
                    "cannot start backend {backend_id:?} from state {:?}",
                    guard.state
                )));
            }
        }

        let adapter = self.registry.get(backend_id).ok_or_else(|| {
            NexusError::BackendUnavailable(format!("backend {backend_id:?} is not registered"))
        })?;

        let status = adapter.status();
        if !status.available || status.trust != BackendTrustStatus::Verified {
            return Err(NexusError::BackendUnavailable(format!(
                "backend {backend_id:?} is unavailable (trust={:?}, reason={:?})",
                status.trust, status.reason
            )));
        }

        self.transition_to(
            CoreState::Starting,
            Some(op_id),
            Some(snapshot.revision),
            None,
        )
        .await;

        let start_res = self
            .run_start_sequence(&adapter, snapshot, &cancel, op_id)
            .await;

        match start_res {
            Ok(health) => {
                {
                    let mut guard = self.inner.write().await;
                    guard.active_backend = Some(backend_id);
                    guard.active_revision = Some(snapshot.revision);
                    guard.last_error = None;
                    guard.last_health = Some(health.clone());
                }
                let target_state = if health.degraded {
                    CoreState::Degraded
                } else {
                    CoreState::Running
                };
                self.transition_to(target_state, Some(op_id), Some(snapshot.revision), None)
                    .await;
                self.events.publish(
                    EventKind::OperationFinished,
                    Some(snapshot.revision),
                    Some(op_id),
                    json!({ "operation": "start", "outcome": "ok" }),
                );
                Ok(op_id)
            }
            Err(err) => {
                // Best-effort cleanup and reconcile so no orphan backend process remains.
                let cleanup_ok = self.cleanup_after_failed_start(&adapter).await;
                let final_state = if matches!(err, NexusError::Cancelled(_)) && cleanup_ok {
                    CoreState::Stopped
                } else {
                    CoreState::Faulted
                };
                self.transition_to(
                    final_state,
                    Some(op_id),
                    Some(snapshot.revision),
                    Some(err.to_string()),
                )
                .await;
                self.events.publish(
                    EventKind::OperationFinished,
                    Some(snapshot.revision),
                    Some(op_id),
                    json!({
                        "operation": "start",
                        "outcome": "error",
                        "code": err.code(),
                        "cleanup_ok": cleanup_ok
                    }),
                );
                Err(err)
            }
        }
    }

    /// Stops the active backend idempotently.
    ///
    /// Concurrent `stop()` calls are serialized and safe; calling `stop()` when already `Stopped`
    /// succeeds without touching any external process.
    pub async fn stop(&self) -> Result<OperationId, NexusError> {
        let op_id = OperationId::new();
        let _op_guard = self.op_lock.lock().await;

        let (current_state, active_backend, active_revision) = {
            let guard = self.inner.read().await;
            (guard.state, guard.active_backend, guard.active_revision)
        };

        if current_state == CoreState::Stopped {
            self.events.publish(
                EventKind::OperationFinished,
                active_revision,
                Some(op_id),
                json!({ "operation": "stop", "outcome": "already_stopped" }),
            );
            return Ok(op_id);
        }

        self.transition_to(CoreState::Stopping, Some(op_id), active_revision, None)
            .await;

        let stop_result = if let Some(backend_id) = active_backend {
            if let Some(adapter) = self.registry.get(backend_id) {
                match tokio::time::timeout(self.timeouts.stop, adapter.stop()).await {
                    Ok(res) => res,
                    Err(_) => Err(NexusError::Timeout(format!(
                        "stop timed out after {:?}",
                        self.timeouts.stop
                    ))),
                }
            } else {
                Ok(())
            }
        } else {
            Ok(())
        };

        match stop_result {
            Ok(()) => {
                {
                    let mut guard = self.inner.write().await;
                    guard.active_backend = None;
                    guard.active_revision = None;
                    guard.last_error = None;
                    guard.last_health = None;
                }
                self.transition_to(CoreState::Stopped, Some(op_id), None, None)
                    .await;
                self.events.publish(
                    EventKind::OperationFinished,
                    None,
                    Some(op_id),
                    json!({ "operation": "stop", "outcome": "ok" }),
                );
                Ok(op_id)
            }
            Err(err) => {
                self.transition_to(
                    CoreState::Faulted,
                    Some(op_id),
                    active_revision,
                    Some(err.to_string()),
                )
                .await;
                self.events.publish(
                    EventKind::OperationFinished,
                    active_revision,
                    Some(op_id),
                    json!({ "operation": "stop", "outcome": "error", "code": err.code() }),
                );
                Err(err)
            }
        }
    }

    /// Polls live backend health and transitions `Running` -> `Degraded` / `Faulted` on crash.
    pub async fn poll_health(&self) -> Result<Option<BackendHealthReport>, NexusError> {
        let (state, active_backend, active_revision) = {
            let guard = self.inner.read().await;
            (guard.state, guard.active_backend, guard.active_revision)
        };

        if !matches!(state, CoreState::Running | CoreState::Degraded) {
            return Ok(None);
        }

        let Some(backend_id) = active_backend else {
            return Ok(None);
        };
        let Some(adapter) = self.registry.get(backend_id) else {
            return Err(NexusError::BackendUnavailable(format!(
                "active backend {backend_id:?} disappeared from registry"
            )));
        };

        let health_res = tokio::time::timeout(self.timeouts.health, adapter.health()).await;
        match health_res {
            Ok(Ok(report)) => {
                {
                    let mut guard = self.inner.write().await;
                    guard.last_health = Some(report.clone());
                }
                if !report.alive {
                    let reason = format!(
                        "backend {backend_id:?} exited unexpectedly (exit_code={:?}): {}",
                        report.exit_code, report.evidence
                    );
                    self.events.publish(
                        EventKind::BackendState,
                        active_revision,
                        None,
                        json!({
                            "backend": backend_id,
                            "alive": false,
                            "exit_code": report.exit_code,
                            "evidence": report.evidence
                        }),
                    );
                    self.transition_to(CoreState::Faulted, None, active_revision, Some(reason))
                        .await;
                } else if report.degraded && state == CoreState::Running {
                    self.transition_to(
                        CoreState::Degraded,
                        None,
                        active_revision,
                        Some(report.evidence.clone()),
                    )
                    .await;
                } else if !report.degraded && state == CoreState::Degraded {
                    self.transition_to(CoreState::Running, None, active_revision, None)
                        .await;
                }
                Ok(Some(report))
            }
            Ok(Err(err)) => {
                self.transition_to(
                    CoreState::Faulted,
                    None,
                    active_revision,
                    Some(err.to_string()),
                )
                .await;
                Err(err)
            }
            Err(_) => {
                let err = NexusError::Timeout(format!(
                    "health check timed out after {:?}",
                    self.timeouts.health
                ));
                self.transition_to(
                    CoreState::Degraded,
                    None,
                    active_revision,
                    Some(err.to_string()),
                )
                .await;
                Err(err)
            }
        }
    }

    async fn run_start_sequence(
        &self,
        adapter: &Arc<dyn BackendAdapter>,
        snapshot: &ConfigSnapshot,
        cancel: &CancelSignal,
        op_id: OperationId,
    ) -> Result<BackendHealthReport, NexusError> {
        let fut = async {
            self.events.publish(
                EventKind::OperationProgress,
                Some(snapshot.revision),
                Some(op_id),
                json!({ "stage": "validate" }),
            );
            adapter.validate(snapshot).await?;

            self.events.publish(
                EventKind::OperationProgress,
                Some(snapshot.revision),
                Some(op_id),
                json!({ "stage": "prepare" }),
            );
            adapter.prepare(snapshot).await?;

            self.events.publish(
                EventKind::OperationProgress,
                Some(snapshot.revision),
                Some(op_id),
                json!({ "stage": "start" }),
            );
            adapter.start(snapshot).await?;

            self.events.publish(
                EventKind::OperationProgress,
                Some(snapshot.revision),
                Some(op_id),
                json!({ "stage": "verify_health" }),
            );
            let health = adapter.health().await?;
            if !health.alive {
                return Err(NexusError::BackendUnavailable(format!(
                    "backend failed health check immediately after start: {}",
                    health.evidence
                )));
            }
            Ok(health)
        };

        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                Err(NexusError::Cancelled("start operation cancelled".to_string()))
            }
            timed = tokio::time::timeout(self.timeouts.start, fut) => {
                match timed {
                    Ok(res) => res,
                    Err(_) => Err(NexusError::Timeout(format!(
                        "start timed out after {:?}",
                        self.timeouts.start
                    ))),
                }
            }
        }
    }

    async fn cleanup_after_failed_start(&self, adapter: &Arc<dyn BackendAdapter>) -> bool {
        let stop_ok = tokio::time::timeout(self.timeouts.stop, adapter.stop())
            .await
            .is_ok_and(|r| r.is_ok());
        let reconcile_ok = tokio::time::timeout(self.timeouts.stop, adapter.reconcile())
            .await
            .is_ok_and(|r| {
                matches!(
                    r,
                    Ok(ReconcileOutcome::Clean | ReconcileOutcome::Recovered { .. })
                )
            });
        stop_ok && reconcile_ok
    }

    async fn transition_to(
        &self,
        next: CoreState,
        op_id: Option<OperationId>,
        revision: Option<ConfigRevision>,
        error: Option<String>,
    ) {
        let prev = {
            let mut guard = self.inner.write().await;
            let prev = guard.state;
            guard.state = next;
            guard.last_error = error.clone();
            prev
        };
        if prev != next {
            self.events.publish(
                EventKind::CoreState,
                revision,
                op_id,
                json!({
                    "from": prev,
                    "to": next,
                    "error": error
                }),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use nexus_backend::{BackendHealthReport, ReconcileOutcome};
    use nexus_config::NexusConfig;
    use nexus_types::{BackendCapabilities, BackendStatus, ErrorCode, ReloadScope, RoutingMode};

    use super::*;

    struct MockBackend {
        trust: BackendTrustStatus,
        available: bool,
        start_delay: Duration,
        alive: AtomicBool,
        degraded: AtomicBool,
        exit_code: Mutex<Option<i32>>,
        start_calls: AtomicUsize,
        stop_calls: AtomicUsize,
        reconcile_calls: AtomicUsize,
    }

    impl MockBackend {
        fn verified() -> Self {
            Self {
                trust: BackendTrustStatus::Verified,
                available: true,
                start_delay: Duration::from_millis(5),
                alive: AtomicBool::new(false),
                degraded: AtomicBool::new(false),
                exit_code: Mutex::new(None),
                start_calls: AtomicUsize::new(0),
                stop_calls: AtomicUsize::new(0),
                reconcile_calls: AtomicUsize::new(0),
            }
        }

        fn unverified() -> Self {
            Self {
                trust: BackendTrustStatus::Unverified,
                available: false,
                ..Self::verified()
            }
        }

        async fn simulate_crash(&self, code: i32) {
            self.alive.store(false, Ordering::SeqCst);
            let mut guard = self.exit_code.lock().await;
            *guard = Some(code);
        }
    }

    #[async_trait]
    impl BackendAdapter for MockBackend {
        fn id(&self) -> BackendId {
            BackendId::Zapret2
        }

        fn version(&self) -> Option<String> {
            Some("v1.0.7-test".to_string())
        }

        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities {
                platform: "windows-x64".to_string(),
                match_fields: vec![],
                routing_modes: vec![RoutingMode::PacketDesync],
                reload_scope: ReloadScope::RestartRequired,
                stats_available: false,
                requires_elevation: true,
            }
        }

        fn status(&self) -> BackendStatus {
            BackendStatus {
                id: BackendId::Zapret2,
                version: self.version(),
                trust: self.trust,
                available: self.available,
                reason: if self.available {
                    None
                } else {
                    Some("NOT_VERIFIED".to_string())
                },
            }
        }

        async fn validate(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
            Ok(())
        }

        async fn prepare(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
            Ok(())
        }

        async fn start(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.start_delay).await;
            self.alive.store(true, Ordering::SeqCst);
            Ok(())
        }

        async fn health(&self) -> Result<BackendHealthReport, NexusError> {
            let alive = self.alive.load(Ordering::SeqCst);
            let degraded = self.degraded.load(Ordering::SeqCst);
            let exit_code = *self.exit_code.lock().await;
            Ok(BackendHealthReport {
                alive,
                degraded,
                evidence: if alive {
                    "mock process alive".to_string()
                } else {
                    "mock process exited".to_string()
                },
                exit_code,
            })
        }

        async fn stop(&self) -> Result<(), NexusError> {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
            self.alive.store(false, Ordering::SeqCst);
            Ok(())
        }

        async fn reconcile(&self) -> Result<ReconcileOutcome, NexusError> {
            self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
            self.alive.store(false, Ordering::SeqCst);
            Ok(ReconcileOutcome::Clean)
        }
    }

    fn test_snapshot() -> ConfigSnapshot {
        match ConfigSnapshot::try_new(1, NexusConfig::default()) {
            Ok(s) => s,
            Err(e) => panic!("default config must be valid: {e}"),
        }
    }

    fn make_supervisor(backend: Arc<MockBackend>, timeouts: SupervisorTimeouts) -> Arc<Supervisor> {
        let reg = BackendRegistry::new();
        if let Err(e) = reg.register(backend) {
            panic!("failed to register mock backend: {e}");
        }
        let events = Arc::new(EventBus::default());
        Arc::new(Supervisor::new(Arc::new(reg), events, timeouts))
    }

    #[tokio::test]
    async fn start_and_stop_lifecycle_emits_ordered_events() {
        let backend = Arc::new(MockBackend::verified());
        let sup = make_supervisor(backend, SupervisorTimeouts::default());
        let mut rx = sup.events().subscribe();
        let snap = test_snapshot();

        let start_res = sup
            .start(BackendId::Zapret2, &snap, CancelSignal::new())
            .await;
        assert!(start_res.is_ok());
        assert_eq!(sup.snapshot().await.state, CoreState::Running);

        let stop_res = sup.stop().await;
        assert!(stop_res.is_ok());
        assert_eq!(sup.snapshot().await.state, CoreState::Stopped);

        let mut prev_seq = 0;
        let mut saw_running = false;
        let mut saw_stopped = false;
        while let Ok(ev) = rx.try_recv() {
            assert!(ev.sequence > prev_seq);
            prev_seq = ev.sequence;
            if ev.kind == EventKind::CoreState {
                if ev.payload["to"] == "running" {
                    saw_running = true;
                }
                if ev.payload["to"] == "stopped" {
                    saw_stopped = true;
                }
            }
        }
        assert!(saw_running);
        assert!(saw_stopped);
    }

    #[tokio::test]
    async fn duplicate_start_returns_conflict() {
        let mut raw = MockBackend::verified();
        raw.start_delay = Duration::from_millis(80);
        let backend = Arc::new(raw);
        let sup = make_supervisor(Arc::clone(&backend), SupervisorTimeouts::default());
        let snap = test_snapshot();

        let sup_a = Arc::clone(&sup);
        let snap_a = snap.clone();
        let handle_a = tokio::spawn(async move {
            sup_a
                .start(BackendId::Zapret2, &snap_a, CancelSignal::new())
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let dup = sup
            .start(BackendId::Zapret2, &snap, CancelSignal::new())
            .await;
        assert!(dup.is_err());
        if let Err(err) = dup {
            assert_eq!(err.code(), ErrorCode::Conflict);
        }

        let res_a = handle_a.await;
        assert!(res_a.is_ok());
        if let Ok(inner) = res_a {
            assert!(inner.is_ok());
        }
        assert_eq!(backend.start_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn start_timeout_transitions_to_faulted_and_cleans_up() {
        let mut raw = MockBackend::verified();
        raw.start_delay = Duration::from_millis(200);
        let backend = Arc::new(raw);
        let timeouts = SupervisorTimeouts {
            start: Duration::from_millis(30),
            stop: Duration::from_secs(1),
            health: Duration::from_secs(1),
        };
        let sup = make_supervisor(Arc::clone(&backend), timeouts);
        let snap = test_snapshot();

        let err = sup
            .start(BackendId::Zapret2, &snap, CancelSignal::new())
            .await;
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Timeout);
        }
        assert_eq!(sup.snapshot().await.state, CoreState::Faulted);
        assert!(backend.stop_calls.load(Ordering::SeqCst) >= 1);
        assert!(backend.reconcile_calls.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn start_cancellation_rolls_back_cleanly() {
        let mut raw = MockBackend::verified();
        raw.start_delay = Duration::from_millis(200);
        let backend = Arc::new(raw);
        let sup = make_supervisor(Arc::clone(&backend), SupervisorTimeouts::default());
        let snap = test_snapshot();
        let cancel = CancelSignal::new();

        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            cancel_trigger.cancel();
        });

        let err = sup.start(BackendId::Zapret2, &snap, cancel).await;
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Cancelled);
        }
        assert_eq!(sup.snapshot().await.state, CoreState::Stopped);
        assert!(backend.reconcile_calls.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn concurrent_stop_and_stop_twice_are_idempotent() {
        let backend = Arc::new(MockBackend::verified());
        let sup = make_supervisor(Arc::clone(&backend), SupervisorTimeouts::default());
        let snap = test_snapshot();

        assert!(
            sup.start(BackendId::Zapret2, &snap, CancelSignal::new())
                .await
                .is_ok()
        );

        let sup_a = Arc::clone(&sup);
        let sup_b = Arc::clone(&sup);
        let (res_a, res_b) = tokio::join!(sup_a.stop(), sup_b.stop());
        assert!(res_a.is_ok());
        assert!(res_b.is_ok());
        assert_eq!(sup.snapshot().await.state, CoreState::Stopped);

        // Stopping a third time while already Stopped is still idempotent Ok.
        assert!(sup.stop().await.is_ok());
        assert_eq!(backend.stop_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn backend_crash_transitions_running_to_faulted_with_evidence() {
        let backend = Arc::new(MockBackend::verified());
        let sup = make_supervisor(Arc::clone(&backend), SupervisorTimeouts::default());
        let snap = test_snapshot();

        assert!(
            sup.start(BackendId::Zapret2, &snap, CancelSignal::new())
                .await
                .is_ok()
        );
        assert_eq!(sup.snapshot().await.state, CoreState::Running);

        backend.simulate_crash(200).await;
        let report = sup.poll_health().await;
        assert!(report.is_ok());
        let state_snap = sup.snapshot().await;
        assert_eq!(state_snap.state, CoreState::Faulted);
        assert!(
            state_snap
                .last_error
                .as_deref()
                .is_some_and(|m| m.contains("200"))
        );
    }

    #[tokio::test]
    async fn unverified_backend_cannot_reach_running() {
        let backend = Arc::new(MockBackend::unverified());
        let sup = make_supervisor(backend, SupervisorTimeouts::default());
        let snap = test_snapshot();

        let err = sup
            .start(BackendId::Zapret2, &snap, CancelSignal::new())
            .await;
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::BackendUnavailable);
        }
        assert_eq!(sup.snapshot().await.state, CoreState::Stopped);
    }

    #[tokio::test]
    async fn default_reload_returns_unsupported() {
        let backend = MockBackend::verified();
        let snap = test_snapshot();
        let err = backend.reload(&snap).await;
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Unsupported);
        }
    }
}
