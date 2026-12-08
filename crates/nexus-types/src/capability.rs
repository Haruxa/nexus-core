use serde::{Deserialize, Serialize};

/// Supported data-plane backend identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendId {
    NexusEngine,
    Zapret2,
    Mihomo,
    Direct,
}

/// Trust/verification state of a backend's binaries and scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BackendTrustStatus {
    Unverified,
    Verified,
    Tampered,
    Missing,
}

/// Reload capability exposed by a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadScope {
    Unsupported,
    RestartRequired,
    ListsOnly,
    Atomic,
}

/// Packet/flow matching fields a backend may or may not support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchField {
    Domain,
    IpCidr,
    Port,
    Protocol,
    L7,
    Interface,
    App,
}

/// Routing modes a backend may support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    PacketDesync,
    Proxy,
    Direct,
}

/// Explicit capability descriptor returned by a backend adapter.
/// Unknown capabilities are never treated as supported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub platform: String,
    pub match_fields: Vec<MatchField>,
    pub routing_modes: Vec<RoutingMode>,
    pub reload_scope: ReloadScope,
    pub stats_available: bool,
    pub requires_elevation: bool,
}

impl BackendCapabilities {
    /// Returns `true` only if the backend explicitly declares support for `field`.
    #[must_use]
    pub fn supports_match_field(&self, field: MatchField) -> bool {
        self.match_fields.contains(&field)
    }
}

/// Runtime status snapshot of a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendStatus {
    pub id: BackendId,
    pub version: Option<String>,
    pub trust: BackendTrustStatus,
    pub available: bool,
    pub reason: Option<String>,
}
