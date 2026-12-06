//! Smart Adaptive Controller integration (`F02-02`): wires `AdaptiveController`,
//! local `NexusStorage` network memory, manual override, decision audit events, and rollback.

use std::sync::Arc;

use nexus_adaptive::{
    AdaptationAction, AdaptationDecision, AdaptiveController, AdaptivePolicy, ProfileObservation,
};
use nexus_storage::NexusStorage;
use nexus_types::{ConfigRevision, EventKind, NexusError};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex;

use crate::events::EventBus;

/// Result of running one Smart evaluation + scoped apply cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartApplyOutcome {
    pub decision: AdaptationDecision,
    pub active_profile: String,
    pub rolled_back: bool,
}

/// Coordinates deterministic profile adaptation with local network memory and audit events.
#[derive(Debug)]
pub struct SmartService {
    controller: Mutex<AdaptiveController>,
    storage: Arc<NexusStorage>,
    events: Arc<EventBus>,
}

impl SmartService {
    #[must_use]
    pub fn new(
        policy: AdaptivePolicy,
        initial_profile: impl Into<String>,
        storage: Arc<NexusStorage>,
        events: Arc<EventBus>,
    ) -> Self {
        Self {
            controller: Mutex::new(AdaptiveController::new(policy, initial_profile)),
            storage,
            events,
        }
    }

    pub async fn set_manual_override(&self, enabled: bool) {
        self.controller.lock().await.set_manual_override(enabled);
    }

    pub async fn active_profile(&self) -> String {
        self.controller.lock().await.current_profile().to_string()
    }

    /// Evaluates local network memory for `network_alias` at `now_unix_secs`, applies any
    /// profile switch via `apply_profile`, emits `decision.recorded`, and rolls back on failure.
    pub async fn evaluate_and_apply<F>(
        &self,
        network_alias: &str,
        now_unix_secs: u64,
        revision: Option<ConfigRevision>,
        apply_profile: F,
    ) -> Result<SmartApplyOutcome, NexusError>
    where
        F: FnOnce(&str) -> Result<(), NexusError>,
    {
        let now_ms = i64::try_from(now_unix_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        let records = self.storage.list_network_memory(network_alias, now_ms)?;
        let observations: Vec<ProfileObservation> = records
            .into_iter()
            .map(|r| ProfileObservation {
                profile_id: r.profile_name,
                successes: r.success_count,
                failures: r.failure_count,
                median_rtt_ms: r.median_rtt_ms,
            })
            .collect();

        let mut ctrl = self.controller.lock().await;
        let previous = ctrl.current_profile().to_string();
        let decision = ctrl.evaluate(now_unix_secs, &observations);

        let (active_profile, rolled_back) = match &decision.action {
            AdaptationAction::KeepCurrent => (previous, false),
            AdaptationAction::SwitchProfile { to } => {
                if let Err(err) = apply_profile(to) {
                    // Roll back controller state to previous known-good profile.
                    let mut restored = AdaptiveController::new(
                        AdaptivePolicy {
                            manual_override: true,
                            ..AdaptivePolicy::default()
                        },
                        previous.clone(),
                    );
                    restored.set_manual_override(false);
                    *ctrl = restored;
                    self.events.publish(
                        EventKind::DecisionRecorded,
                        revision,
                        None,
                        json!({
                            "network_alias": network_alias,
                            "action": "rollback",
                            "failed_target": to,
                            "restored_profile": previous,
                            "reason": err.to_string(),
                        }),
                    );
                    return Ok(SmartApplyOutcome {
                        decision,
                        active_profile: previous,
                        rolled_back: true,
                    });
                }
                (to.clone(), false)
            }
        };

        self.events.publish(
            EventKind::DecisionRecorded,
            revision,
            None,
            json!({
                "network_alias": network_alias,
                "action": decision.action,
                "active_profile": active_profile,
                "reason": decision.reason,
            }),
        );

        Ok(SmartApplyOutcome {
            decision,
            active_profile,
            rolled_back,
        })
    }
}

#[cfg(test)]
mod tests {
    use nexus_storage::NetworkProfileMemory;

    use super::*;

    fn seed_memory(store: &NexusStorage, alias: &str, profile: &str, ok: u64, fail: u64) {
        let rec = NetworkProfileMemory {
            network_alias: alias.to_string(),
            profile_name: profile.to_string(),
            backend_id: "zapret2".to_string(),
            config_revision: 1,
            success_count: ok,
            failure_count: fail,
            median_rtt_ms: Some(30),
            updated_at_unix_ms: 1_000,
            expires_at_unix_ms: 9_000_000_000,
        };
        assert!(store.upsert_network_memory(&rec).is_ok());
    }

    #[tokio::test]
    async fn applies_switch_records_decision_and_rolls_back_on_apply_error() {
        let store = match NexusStorage::open_in_memory() {
            Ok(s) => Arc::new(s),
            Err(e) => panic!("storage failed: {e}"),
        };
        seed_memory(&store, "net-1", "general", 3, 7);
        seed_memory(&store, "net-1", "alt2", 9, 1);

        let events = Arc::new(EventBus::default());
        let mut rx = events.subscribe();
        let svc = SmartService::new(
            AdaptivePolicy::default(),
            "general",
            Arc::clone(&store),
            Arc::clone(&events),
        );

        // Simulated apply failure -> rolls back to "general" and emits DecisionRecorded.
        let rolled = match svc
            .evaluate_and_apply("net-1", 2000, Some(1), |_| {
                Err(NexusError::BackendUnavailable("stage failed".to_string()))
            })
            .await
        {
            Ok(o) => o,
            Err(e) => panic!("unexpected err: {e}"),
        };
        assert!(rolled.rolled_back);
        assert_eq!(rolled.active_profile, "general");
        assert_eq!(svc.active_profile().await, "general");

        // Now allow apply -> switches to "alt2".
        let switched = match svc
            .evaluate_and_apply("net-1", 3000, Some(1), |_| Ok(()))
            .await
        {
            Ok(o) => o,
            Err(e) => panic!("unexpected err: {e}"),
        };
        assert!(!switched.rolled_back);
        assert_eq!(switched.active_profile, "alt2");

        let ev = rx.try_recv();
        assert!(ev.is_ok());
        if let Ok(e) = ev {
            assert_eq!(e.kind, EventKind::DecisionRecorded);
        }
    }
}
