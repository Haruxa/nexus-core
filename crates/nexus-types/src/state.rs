use serde::{Deserialize, Serialize};

/// Operating modes defined in `ARCHITECTURE.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreMode {
    Classic,
    Smart,
    Hybrid,
    Expert,
}

/// Core supervisor lifecycle state machine (`ARCHITECTURE.md`).
///
/// `Running` means the verified backend process is alive and checked — never that all sites work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreState {
    Stopped,
    Starting,
    Running,
    Degraded,
    Stopping,
    Faulted,
}

impl CoreState {
    /// Checks whether transitioning from `self` to `next` is valid in the supervisor state machine.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Stopped, Self::Starting)
                | (
                    Self::Starting,
                    Self::Running | Self::Degraded | Self::Stopping | Self::Faulted | Self::Stopped
                )
                | (
                    Self::Running,
                    Self::Degraded | Self::Stopping | Self::Faulted
                )
                | (
                    Self::Degraded,
                    Self::Running | Self::Stopping | Self::Faulted
                )
                | (Self::Stopping, Self::Stopped | Self::Faulted)
                | (
                    Self::Faulted,
                    Self::Stopping | Self::Stopped | Self::Starting
                )
        )
    }
}

/// Observed health state for a monitored service (`ARCHITECTURE.md`, `DESIGN.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceHealthState {
    Unknown,
    Checking,
    Healthy,
    Degraded,
    Unavailable,
}

/// Health observation record carrying explicit timestamp and evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHealthObservation {
    pub service_id: String,
    pub state: ServiceHealthState,
    pub observed_at_unix_ms: Option<u64>,
    pub evidence: Option<String>,
}

impl ServiceHealthObservation {
    /// Constructs an honest `Unknown` observation when no health sample exists yet.
    #[must_use]
    pub fn unknown(service_id: impl Into<String>) -> Self {
        Self {
            service_id: service_id.into(),
            state: ServiceHealthState::Unknown,
            observed_at_unix_ms: None,
            evidence: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_core_state_transitions() {
        assert!(CoreState::Stopped.can_transition_to(CoreState::Starting));
        assert!(CoreState::Starting.can_transition_to(CoreState::Running));
        assert!(CoreState::Starting.can_transition_to(CoreState::Faulted));
        assert!(CoreState::Running.can_transition_to(CoreState::Degraded));
        assert!(CoreState::Running.can_transition_to(CoreState::Stopping));
        assert!(CoreState::Stopping.can_transition_to(CoreState::Stopped));
        assert!(CoreState::Faulted.can_transition_to(CoreState::Stopped));
    }

    #[test]
    fn invalid_core_state_transitions_are_rejected() {
        // Cannot jump directly from Stopped to Running without Starting.
        assert!(!CoreState::Stopped.can_transition_to(CoreState::Running));
        assert!(!CoreState::Stopped.can_transition_to(CoreState::Stopping));
        assert!(!CoreState::Stopping.can_transition_to(CoreState::Running));
    }

    #[test]
    fn unknown_health_has_no_fabricated_evidence() {
        let obs = ServiceHealthObservation::unknown("discord");
        assert_eq!(obs.state, ServiceHealthState::Unknown);
        assert!(obs.observed_at_unix_ms.is_none());
        assert!(obs.evidence.is_none());
    }
}
