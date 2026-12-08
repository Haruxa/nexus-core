use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_backend::BackendRegistry;
use nexus_config::ConfigSnapshot;
use nexus_core::Supervisor;
use nexus_engine::{DesyncStrategy, NexusEngineAdapter};
use nexus_radar_server::RadarConsent;
use nexus_storage::NexusStorage;
use nexus_tgws::TgWsService;
use nexus_types::{BackendId, ErrorCode, OperationId, ServiceHealthObservation};
use nexus_windivert::{WinDivertTransport, WindowsProcessResolver};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::auth::ApiToken;
use crate::flowseal_sync::default_flowseal_dir;
use crate::windivert_sync::default_windivert_dir;

/// Maximum tracked operations kept in bounded memory.
const MAX_TRACKED_OPERATIONS: usize = 256;

/// Maximum structured application log entries kept in bounded memory.
const MAX_APP_LOG_ENTRIES: usize = 300;

/// Structured log entry exposed via `GET /v1/logs` (never contains tokens or packet payloads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLogEntry {
    pub id: u64,
    pub timestamp_unix_ms: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRecord {
    pub operation_id: OperationId,
    pub kind: String,
    pub state: OperationState,
    pub error_code: Option<ErrorCode>,
    pub message: Option<String>,
}

/// Shared state for the local Axum API router.
#[derive(Clone)]
pub struct ApiState {
    pub token: ApiToken,
    pub supervisor: Arc<Supervisor>,
    pub registry: Arc<BackendRegistry>,
    pub native_engine: Arc<NexusEngineAdapter>,
    pub storage: Arc<NexusStorage>,
    pub tgws: Arc<TgWsService>,
    pub active_config: Arc<RwLock<ConfigSnapshot>>,
    pub active_profile: Arc<RwLock<Option<String>>>,
    pub service_health: Arc<RwLock<Vec<ServiceHealthObservation>>>,
    pub radar_consent: Arc<RwLock<RadarConsent>>,
    pub operations: Arc<RwLock<HashMap<OperationId, OperationRecord>>>,
    pub app_logs: Arc<RwLock<VecDeque<AppLogEntry>>>,
    pub log_seq: Arc<AtomicU64>,
    pub log_file_path: Option<PathBuf>,
}

impl std::fmt::Debug for ApiState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiState")
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

impl ApiState {
    #[must_use]
    pub fn new(
        token: ApiToken,
        supervisor: Arc<Supervisor>,
        registry: Arc<BackendRegistry>,
        storage: Arc<NexusStorage>,
        initial_config: ConfigSnapshot,
    ) -> Self {
        let log_file_path = default_log_file_path();
        #[cfg(test)]
        let tgws_cfg_path = None;
        #[cfg(not(test))]
        let tgws_cfg_path = TgWsService::default_config_path();
        let native_engine = Arc::new(NexusEngineAdapter::new(
            Arc::new(WinDivertTransport::with_search_dirs(vec![
                default_windivert_dir(),
                default_flowseal_dir(),
            ])),
            Arc::new(WindowsProcessResolver::new()),
            DesyncStrategy::default(),
        ));
        if registry.get(BackendId::NexusEngine).is_none() {
            let _ = registry
                .register(Arc::clone(&native_engine) as Arc<dyn nexus_backend::BackendAdapter>);
        }
        let state = Self {
            token,
            supervisor,
            registry,
            native_engine,
            storage,
            tgws: Arc::new(TgWsService::new(tgws_cfg_path)),
            active_config: Arc::new(RwLock::new(initial_config)),
            active_profile: Arc::new(RwLock::new(None)),
            service_health: Arc::new(RwLock::new(vec![
                ServiceHealthObservation::unknown("YouTube"),
                ServiceHealthObservation::unknown("Discord"),
                ServiceHealthObservation::unknown("Telegram"),
            ])),
            radar_consent: Arc::new(RwLock::new(RadarConsent::default())),
            operations: Arc::new(RwLock::new(HashMap::new())),
            app_logs: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_APP_LOG_ENTRIES))),
            log_seq: Arc::new(AtomicU64::new(1)),
            log_file_path,
        };
        state.push_log_sync("INFO", "core", "Локальное ядро Nexus Core запущено");
        state
    }

    pub async fn push_log(&self, level: &str, source: &str, message: impl Into<String>) {
        let entry = self.make_log_entry(level, source, message.into());
        self.append_log_file(&entry);
        let mut logs = self.app_logs.write().await;
        if logs.len() >= MAX_APP_LOG_ENTRIES {
            logs.pop_front();
        }
        logs.push_back(entry);
    }

    pub fn push_log_sync(&self, level: &str, source: &str, message: impl Into<String>) {
        let entry = self.make_log_entry(level, source, message.into());
        self.append_log_file(&entry);
        if let Ok(mut logs) = self.app_logs.try_write() {
            if logs.len() >= MAX_APP_LOG_ENTRIES {
                logs.pop_front();
            }
            logs.push_back(entry);
        }
    }

    pub async fn snapshot_logs(&self) -> Vec<AppLogEntry> {
        self.app_logs.read().await.iter().cloned().collect()
    }

    pub async fn clear_logs(&self) {
        self.app_logs.write().await.clear();
    }

    fn make_log_entry(&self, level: &str, source: &str, message: String) -> AppLogEntry {
        let id = self.log_seq.fetch_add(1, Ordering::Relaxed);
        let timestamp_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        AppLogEntry {
            id,
            timestamp_unix_ms,
            level: level.to_string(),
            source: source.to_string(),
            message,
        }
    }

    fn append_log_file(&self, entry: &AppLogEntry) {
        let Some(ref path) = self.log_file_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(
                file,
                "[{}] [{}] [{}] {}",
                entry.timestamp_unix_ms, entry.level, entry.source, entry.message
            );
        }
    }

    pub async fn record_operation(&self, rec: OperationRecord) {
        let mut ops = self.operations.write().await;
        if ops.len() >= MAX_TRACKED_OPERATIONS
            && let Some(oldest_key) = ops.keys().next().copied()
        {
            ops.remove(&oldest_key);
        }
        ops.insert(rec.operation_id, rec);
    }

    pub async fn get_operation(&self, id: OperationId) -> Option<OperationRecord> {
        self.operations.read().await.get(&id).cloned()
    }
}

fn default_log_file_path() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    std::env::var("LOCALAPPDATA")
        .ok()
        .map(|base| PathBuf::from(base).join("NexusCore").join("nexus.log"))
}
