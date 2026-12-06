//! Data-plane backend adapter trait, registry, and Hybrid ownership/conflict validation (`F04-02`).
//!
//! Backends must honestly declare their capabilities and never return fake success for
//! unsupported operations (such as live reload or per-app filtering).

pub mod hybrid;

pub use hybrid::{
    HybridActivationPlan, HybridValidationResult, MihomoOwnership, Zapret2Ownership,
    validate_hybrid_plan,
};

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use nexus_config::ConfigSnapshot;
use nexus_types::{BackendCapabilities, BackendId, BackendStatus, NexusError};
use serde::{Deserialize, Serialize};

/// Health status reported by a backend adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendHealthReport {
    pub alive: bool,
    pub degraded: bool,
    pub evidence: String,
    pub exit_code: Option<i32>,
}

/// Outcome of a backend `reconcile()` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconcileOutcome {
    Clean,
    Recovered { details: String },
    Faulted { reason: String },
}

/// Outcome of an optional `reload()` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReloadOutcome {
    AppliedAtomically,
    ListsReloaded,
    RestartRequired { reason: String },
}

/// Unified asynchronous contract implemented by every Nexus data-plane adapter
/// (e.g. `nexus-zapret`, `nexus-mihomo`, `Direct`).
#[async_trait]
pub trait BackendAdapter: Send + Sync {
    /// Unique identifier of this backend.
    fn id(&self) -> BackendId;

    /// Verified version string if known.
    fn version(&self) -> Option<String>;

    /// Explicit, honest capability matrix.
    fn capabilities(&self) -> BackendCapabilities;

    /// Current availability and trust status.
    fn status(&self) -> BackendStatus;

    /// Validates that `snapshot` is compatible with this backend's capabilities and manifest rules.
    async fn validate(&self, snapshot: &ConfigSnapshot) -> Result<(), NexusError>;

    /// Stages resources (lists, manifests, args) without mutating live network state.
    async fn prepare(&self, snapshot: &ConfigSnapshot) -> Result<(), NexusError>;

    /// Starts the verified backend process and waits until readiness is confirmed.
    async fn start(&self, snapshot: &ConfigSnapshot) -> Result<(), NexusError>;

    /// Checks live backend health with concrete evidence.
    async fn health(&self) -> Result<BackendHealthReport, NexusError>;

    /// Stops only Nexus-owned resources idempotently.
    async fn stop(&self) -> Result<(), NexusError>;

    /// Reconciles owned process/driver state after timeout, cancellation, or crash.
    async fn reconcile(&self) -> Result<ReconcileOutcome, NexusError>;

    /// Optional live reload. Defaults to `Unsupported` — adapters must never fake live reload.
    async fn reload(&self, _snapshot: &ConfigSnapshot) -> Result<ReloadOutcome, NexusError> {
        Err(NexusError::Unsupported(format!(
            "backend {:?} does not support live reload; staged restart required",
            self.id()
        )))
    }

    /// Optional recent `(stdout, stderr)` lines captured from the backend child process.
    async fn recent_logs(&self) -> (Vec<String>, Vec<String>) {
        (Vec::new(), Vec::new())
    }
}

/// Thread-safe registry holding configured backend adapters.
#[derive(Default)]
pub struct BackendRegistry {
    adapters: RwLock<HashMap<BackendId, Arc<dyn BackendAdapter>>>,
}

impl std::fmt::Debug for BackendRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<BackendId> = self
            .adapters
            .read()
            .map(|g| g.keys().copied().collect())
            .unwrap_or_default();
        f.debug_struct("BackendRegistry")
            .field("registered", &ids)
            .finish()
    }
}

impl BackendRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, adapter: Arc<dyn BackendAdapter>) -> Result<(), NexusError> {
        let id = adapter.id();
        let mut guard = self
            .adapters
            .write()
            .map_err(|_| NexusError::Internal("BackendRegistry lock poisoned".to_string()))?;
        if guard.contains_key(&id) {
            return Err(NexusError::Conflict(format!(
                "backend adapter {id:?} is already registered"
            )));
        }
        guard.insert(id, adapter);
        Ok(())
    }

    /// Registers or atomically replaces an adapter (e.g. after Flowseal profile sync/selection).
    pub fn register_or_replace(&self, adapter: Arc<dyn BackendAdapter>) -> Result<(), NexusError> {
        let id = adapter.id();
        let mut guard = self
            .adapters
            .write()
            .map_err(|_| NexusError::Internal("BackendRegistry lock poisoned".to_string()))?;
        guard.insert(id, adapter);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, id: BackendId) -> Option<Arc<dyn BackendAdapter>> {
        self.adapters.read().ok().and_then(|g| g.get(&id).cloned())
    }

    #[must_use]
    pub fn statuses(&self) -> Vec<BackendStatus> {
        self.adapters
            .read()
            .map(|g| g.values().map(|a| a.status()).collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_types::{BackendTrustStatus, ReloadScope, RoutingMode};

    struct DummyUnsupportedBackend;

    #[async_trait]
    impl BackendAdapter for DummyUnsupportedBackend {
        fn id(&self) -> BackendId {
            BackendId::Zapret2
        }

        fn version(&self) -> Option<String> {
            None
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
                version: None,
                trust: BackendTrustStatus::Unverified,
                available: false,
                reason: Some("NOT_VERIFIED".to_string()),
            }
        }

        async fn validate(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
            Ok(())
        }

        async fn prepare(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
            Ok(())
        }

        async fn start(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
            Err(NexusError::BackendUnavailable("NOT_VERIFIED".to_string()))
        }

        async fn health(&self) -> Result<BackendHealthReport, NexusError> {
            Ok(BackendHealthReport {
                alive: false,
                degraded: false,
                evidence: "not started".to_string(),
                exit_code: None,
            })
        }

        async fn stop(&self) -> Result<(), NexusError> {
            Ok(())
        }

        async fn reconcile(&self) -> Result<ReconcileOutcome, NexusError> {
            Ok(ReconcileOutcome::Clean)
        }
    }

    #[test]
    fn registry_rejects_duplicate_backend_registration() {
        let reg = BackendRegistry::new();
        assert!(reg.register(Arc::new(DummyUnsupportedBackend)).is_ok());
        let dup = reg.register(Arc::new(DummyUnsupportedBackend));
        assert!(dup.is_err());
    }
}
