//! Shadow Engine isolation capability & bounded probe runner (`F11-01`).
//!
//! Security & truthfulness invariant: if a backend does not prove isolation from live user
//! sessions, shadow experiments are strictly disabled and return `NexusError::Unsupported`.

use std::future::Future;
use std::time::Duration;

use nexus_types::NexusError;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

/// Explicit declaration of whether a backend can isolate shadow probes from active traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowIsolationCapability {
    /// Backend cannot isolate test traffic from active user connections (e.g., global WinDivert).
    Unsupported,
    /// Isolated synthetic/dedicated test fixture connection verified.
    IsolatedTestFixture,
}

/// Resource bounds enforced on every shadow experiment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowProbeBudget {
    pub max_concurrent_probes: usize,
    pub max_duration: Duration,
}

impl Default for ShadowProbeBudget {
    fn default() -> Self {
        Self {
            max_concurrent_probes: 1,
            max_duration: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowProbeResult {
    pub profile_id: String,
    pub succeeded: bool,
    pub elapsed_ms: u64,
    pub evidence: String,
}

/// Executes bounded shadow probes only when isolation is explicitly supported.
#[derive(Debug)]
pub struct ShadowRunner {
    isolation: ShadowIsolationCapability,
    budget: ShadowProbeBudget,
    permits: Semaphore,
}

impl ShadowRunner {
    #[must_use]
    pub fn new(isolation: ShadowIsolationCapability, budget: ShadowProbeBudget) -> Self {
        let concurrency = budget.max_concurrent_probes.max(1);
        Self {
            isolation,
            budget,
            permits: Semaphore::new(concurrency),
        }
    }

    /// Runs a single bounded probe if isolation is proven; otherwise fails closed with `Unsupported`.
    pub async fn run_probe<F, Fut>(
        &self,
        profile_id: &str,
        probe: F,
    ) -> Result<ShadowProbeResult, NexusError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<ShadowProbeResult, NexusError>>,
    {
        if self.isolation != ShadowIsolationCapability::IsolatedTestFixture {
            return Err(NexusError::Unsupported(format!(
                "shadow experiment for '{profile_id}' disabled: backend does not guarantee isolation from active sessions"
            )));
        }

        let _permit = self.permits.try_acquire().map_err(|_| {
            NexusError::Conflict(format!(
                "shadow probe concurrency limit ({}) reached",
                self.budget.max_concurrent_probes
            ))
        })?;

        match tokio::time::timeout(self.budget.max_duration, probe()).await {
            Ok(res) => res,
            Err(_) => Err(NexusError::Timeout(format!(
                "shadow probe for '{profile_id}' aborted after {:?}",
                self.budget.max_duration
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use nexus_types::ErrorCode;

    use super::*;

    #[tokio::test]
    async fn disables_shadow_probes_when_isolation_is_unsupported() {
        let runner = ShadowRunner::new(
            ShadowIsolationCapability::Unsupported,
            ShadowProbeBudget::default(),
        );
        let res = runner
            .run_probe("alt2", || async {
                Ok(ShadowProbeResult {
                    profile_id: "alt2".to_string(),
                    succeeded: true,
                    elapsed_ms: 10,
                    evidence: "should never run".to_string(),
                })
            })
            .await;

        assert!(res.is_err());
        if let Err(e) = res {
            assert_eq!(e.code(), ErrorCode::Unsupported);
        }
    }

    #[tokio::test]
    async fn aborts_isolated_shadow_probe_on_timeout() {
        let runner = ShadowRunner::new(
            ShadowIsolationCapability::IsolatedTestFixture,
            ShadowProbeBudget {
                max_concurrent_probes: 1,
                max_duration: Duration::from_millis(25),
            },
        );
        let res = runner
            .run_probe("alt2", || async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok(ShadowProbeResult {
                    profile_id: "alt2".to_string(),
                    succeeded: true,
                    elapsed_ms: 200,
                    evidence: "too slow".to_string(),
                })
            })
            .await;

        assert!(res.is_err());
        if let Err(e) = res {
            assert_eq!(e.code(), ErrorCode::Timeout);
        }
    }
}
