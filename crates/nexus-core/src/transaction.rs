//! Config transactions (`F08-01`): diff/plan, reload vs restart classification,
//! `expected_revision` optimistic concurrency, staged apply, and rollback with audit events.

use std::sync::Arc;

use nexus_config::{ConfigSnapshot, NexusConfig, validate_config};
use nexus_storage::NexusStorage;
use nexus_types::{ConfigRevision, EventKind, NexusError, ReloadScope};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::events::EventBus;

/// Classification of how a configuration change must be applied to the active backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyAction {
    NoChange,
    ControlPlaneOnly,
    AtomicReload,
    RestartRequired,
}

/// Output of `plan_config_diff()`: changed sections, required apply action, and explicit warnings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigPlan {
    pub current_revision: ConfigRevision,
    pub changed_sections: Vec<String>,
    pub action: ApplyAction,
    pub warnings: Vec<String>,
}

/// Computes a deterministic diff and reload/restart classification between `current` and `proposed`.
pub fn plan_config_diff(
    current: &ConfigSnapshot,
    proposed: &NexusConfig,
    backend_reload_scope: ReloadScope,
) -> Result<ConfigPlan, NexusError> {
    validate_config(proposed)?;

    let mut changed = Vec::new();
    let mut requires_backend_apply = false;

    if current.config.mode != proposed.mode {
        changed.push("mode".to_string());
        requires_backend_apply = true;
    }
    if current.config.startup != proposed.startup {
        changed.push("startup".to_string());
    }
    if current.config.backends != proposed.backends {
        changed.push("backends".to_string());
        requires_backend_apply = true;
    }
    if current.config.rules != proposed.rules {
        changed.push("rules".to_string());
        requires_backend_apply = true;
    }
    if current.config.adaptive != proposed.adaptive {
        changed.push("adaptive".to_string());
    }
    if current.config.memory != proposed.memory {
        changed.push("memory".to_string());
    }
    if current.config.dns != proposed.dns {
        changed.push("dns".to_string());
        requires_backend_apply = true;
    }
    if current.config.radar != proposed.radar {
        changed.push("radar".to_string());
    }
    if current.config.plugins != proposed.plugins {
        changed.push("plugins".to_string());
    }
    if current.config.logging != proposed.logging {
        changed.push("logging".to_string());
    }

    let mut warnings = Vec::new();
    let action = if changed.is_empty() {
        ApplyAction::NoChange
    } else if !requires_backend_apply {
        ApplyAction::ControlPlaneOnly
    } else {
        match backend_reload_scope {
            ReloadScope::Atomic => ApplyAction::AtomicReload,
            ReloadScope::RestartRequired | ReloadScope::ListsOnly | ReloadScope::Unsupported => {
                warnings.push(
                    "active backend does not support atomic live reload; applying this change requires a staged restart".to_string(),
                );
                ApplyAction::RestartRequired
            }
        }
    };

    Ok(ConfigPlan {
        current_revision: current.revision,
        changed_sections: changed,
        action,
        warnings,
    })
}

/// Outcome of committing a config transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionApplyOutcome {
    pub snapshot: ConfigSnapshot,
    pub plan: ConfigPlan,
    pub rolled_back: bool,
}

/// Manages validated config transactions backed by SQLite revisions and emits audit events.
#[derive(Debug)]
pub struct ConfigTransactionManager {
    storage: Arc<NexusStorage>,
    events: Arc<EventBus>,
}

impl ConfigTransactionManager {
    #[must_use]
    pub fn new(storage: Arc<NexusStorage>, events: Arc<EventBus>) -> Self {
        Self { storage, events }
    }

    /// Validates, plans, and commits a new config revision enforcing `expected_revision`.
    ///
    /// If `apply_hook` returns an error after staging, records a rollback event and restores
    /// the previous known-good config as a new revision so history remains monotonic and auditable.
    pub fn apply_with_rollback<F>(
        &self,
        expected_revision: ConfigRevision,
        proposed: NexusConfig,
        backend_reload_scope: ReloadScope,
        note: &str,
        apply_hook: F,
    ) -> Result<TransactionApplyOutcome, NexusError>
    where
        F: FnOnce(&ConfigSnapshot, &ConfigPlan) -> Result<(), NexusError>,
    {
        let current = self.storage.latest_revision()?.ok_or_else(|| {
            NexusError::Conflict("no active baseline revision exists in storage".to_string())
        })?;
        if current.revision != expected_revision {
            return Err(NexusError::Conflict(format!(
                "stale expected_revision {expected_revision}; active revision is {}",
                current.revision
            )));
        }

        let plan = plan_config_diff(&current, &proposed, backend_reload_scope)?;
        let committed = self
            .storage
            .commit_revision(Some(expected_revision), proposed, note)?;

        if let Err(apply_err) = apply_hook(&committed, &plan) {
            // Rollback to previous known-good configuration.
            let _rolled = self.storage.commit_revision(
                Some(committed.revision),
                current.config.clone(),
                &format!("rollback after failed apply of rev {}", committed.revision),
            )?;
            self.events.publish(
                EventKind::ConfigRollback,
                Some(current.revision),
                None,
                json!({
                    "failed_revision": committed.revision,
                    "restored_from": current.revision,
                    "reason": apply_err.to_string(),
                }),
            );
            return Err(apply_err);
        }

        self.events.publish(
            EventKind::ConfigApplied,
            Some(committed.revision),
            None,
            json!({
                "action": plan.action,
                "changed_sections": plan.changed_sections,
            }),
        );

        Ok(TransactionApplyOutcome {
            snapshot: committed,
            plan,
            rolled_back: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use nexus_types::{CoreMode, ErrorCode};

    use super::*;

    #[test]
    fn classifies_restart_required_for_zapret2_and_rejects_stale_revision() {
        let storage = match NexusStorage::open_in_memory() {
            Ok(s) => Arc::new(s),
            Err(e) => panic!("storage init failed: {e}"),
        };
        let events = Arc::new(EventBus::default());
        let rev1 = match storage.commit_revision(None, NexusConfig::default(), "init") {
            Ok(s) => s,
            Err(e) => panic!("init commit failed: {e}"),
        };

        let mgr = ConfigTransactionManager::new(Arc::clone(&storage), Arc::clone(&events));
        let proposed = NexusConfig {
            mode: CoreMode::Expert,
            ..NexusConfig::default()
        };

        // Wrong expected_revision -> Conflict.
        let stale = mgr.apply_with_rollback(
            999,
            proposed.clone(),
            ReloadScope::RestartRequired,
            "stale",
            |_, _| Ok(()),
        );
        assert!(stale.is_err());
        if let Err(e) = stale {
            assert_eq!(e.code(), ErrorCode::Conflict);
        }

        // Valid expected_revision -> commits rev 2 with RestartRequired classification.
        let outcome = match mgr.apply_with_rollback(
            rev1.revision,
            proposed,
            ReloadScope::RestartRequired,
            "switch mode",
            |_, _| Ok(()),
        ) {
            Ok(o) => o,
            Err(e) => panic!("apply failed: {e}"),
        };
        assert_eq!(outcome.snapshot.revision, 2);
        assert_eq!(outcome.plan.action, ApplyAction::RestartRequired);
        assert!(!outcome.plan.warnings.is_empty());
    }

    #[test]
    fn rolls_back_and_emits_rollback_event_when_apply_hook_fails() {
        let storage = match NexusStorage::open_in_memory() {
            Ok(s) => Arc::new(s),
            Err(e) => panic!("storage init failed: {e}"),
        };
        let events = Arc::new(EventBus::default());
        let mut rx = events.subscribe();
        let rev1 = match storage.commit_revision(None, NexusConfig::default(), "init") {
            Ok(s) => s,
            Err(e) => panic!("init commit failed: {e}"),
        };

        let mgr = ConfigTransactionManager::new(Arc::clone(&storage), Arc::clone(&events));
        let proposed = NexusConfig {
            mode: CoreMode::Expert,
            ..NexusConfig::default()
        };

        let res = mgr.apply_with_rollback(
            rev1.revision,
            proposed,
            ReloadScope::RestartRequired,
            "failing apply",
            |_, _| {
                Err(NexusError::BackendUnavailable(
                    "simulated apply failure".to_string(),
                ))
            },
        );
        assert!(res.is_err());

        // Latest revision in storage must be back to Classic (rev 3 rollback of rev 2).
        let latest = match storage.latest_revision() {
            Ok(Some(s)) => s,
            other => panic!("expected rolled back config, got {other:?}"),
        };
        assert_eq!(latest.config.mode, CoreMode::Classic);

        let ev = rx.try_recv();
        assert!(ev.is_ok());
        if let Ok(e) = ev {
            assert_eq!(e.kind, EventKind::ConfigRollback);
        }
    }
}
