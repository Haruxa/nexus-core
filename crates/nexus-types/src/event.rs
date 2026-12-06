use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{ConfigRevision, OperationId};

/// Versioned event kinds defined in `API.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventKind {
    #[serde(rename = "core.state")]
    CoreState,
    #[serde(rename = "backend.state")]
    BackendState,
    #[serde(rename = "health.updated")]
    HealthUpdated,
    #[serde(rename = "config.applied")]
    ConfigApplied,
    #[serde(rename = "config.rollback")]
    ConfigRollback,
    #[serde(rename = "operation.progress")]
    OperationProgress,
    #[serde(rename = "operation.finished")]
    OperationFinished,
    #[serde(rename = "decision.recorded")]
    DecisionRecorded,
    #[serde(rename = "events.gap")]
    EventsGap,
}

/// Monotonically sequenced control-plane event with redacted payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NexusEvent {
    pub sequence: u64,
    pub timestamp_unix_ms: u64,
    #[serde(rename = "type")]
    pub kind: EventKind,
    pub revision: Option<ConfigRevision>,
    pub operation_id: Option<OperationId>,
    pub payload: Value,
}
