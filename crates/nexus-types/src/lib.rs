//! Core domain types, state machines, capabilities, errors, and events for Nexus Core.
//!
//! All other crates depend on `nexus-types` (never on GUI or platform implementations).

pub mod capability;
pub mod error;
pub mod event;
pub mod state;

pub use capability::{
    BackendCapabilities, BackendId, BackendStatus, BackendTrustStatus, MatchField, ReloadScope,
    RoutingMode,
};
pub use error::{ApiErrorBody, ApiErrorEnvelope, ErrorCode, NexusError};
pub use event::{EventKind, NexusEvent};
pub use state::{CoreMode, CoreState, ServiceHealthObservation, ServiceHealthState};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Current configuration schema version supported by Nexus Core.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Current local API major version.
pub const API_MAJOR_VERSION: u32 = 1;

/// Monotonic configuration revision number.
pub type ConfigRevision = u64;

/// Unique identifier for an asynchronous control-plane operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OperationId(pub Uuid);

impl OperationId {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for OperationId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for OperationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
