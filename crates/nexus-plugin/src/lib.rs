//! Fail-closed Plugin Runtime sandbox policy, capability allowlist, and resource quotas (`F16-01`).
//!
//! Security invariants (`SECURITY.md`, `TASKS.md`):
//! - Untrusted plugin execution is strictly disabled by default (`allow_untrusted = false`).
//! - No ambient filesystem, network, or process spawning capabilities exist in the grant enum.
//! - Enforces hard memory, execution time, and fuel quotas before any invocation.

use std::collections::HashSet;

use nexus_types::NexusError;
use serde::{Deserialize, Serialize};

/// Allowlisted capabilities a sandboxed plugin may request.
/// Ambient FS, raw network, and process execution are intentionally absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCapability {
    ReadHealthSummary,
    ObserveRedactedEvents,
    ProposeStrategyHint,
}

/// Hard resource quotas enforced by the plugin host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginQuota {
    pub max_memory_bytes: usize,
    pub max_execution_ms: u64,
    pub max_fuel: u64,
}

impl Default for PluginQuota {
    fn default() -> Self {
        Self {
            max_memory_bytes: 16 * 1024 * 1024,
            max_execution_ms: 100,
            max_fuel: 1_000_000,
        }
    }
}

/// Manifest declared by a plugin package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub version: String,
    pub sha256: String,
    pub signed_and_trusted: bool,
    pub requested_capabilities: Vec<PluginCapability>,
    pub requested_quota: PluginQuota,
}

/// Fail-closed plugin sandbox admission controller.
#[derive(Debug, Clone)]
pub struct PluginSandboxPolicy {
    pub allow_untrusted: bool,
    pub allowed_capabilities: HashSet<PluginCapability>,
    pub max_quota: PluginQuota,
}

impl Default for PluginSandboxPolicy {
    fn default() -> Self {
        Self {
            allow_untrusted: false,
            allowed_capabilities: HashSet::from([
                PluginCapability::ReadHealthSummary,
                PluginCapability::ObserveRedactedEvents,
            ]),
            max_quota: PluginQuota::default(),
        }
    }
}

impl PluginSandboxPolicy {
    /// Admits a plugin manifest only if trust, capabilities, and resource quotas all pass.
    pub fn admit(&self, manifest: &PluginManifest) -> Result<(), NexusError> {
        if manifest.id.trim().is_empty() {
            return Err(NexusError::validation("plugin id must not be empty"));
        }
        if manifest.sha256.len() != 64
            || !manifest
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(NexusError::validation("plugin manifest has invalid SHA256"));
        }
        if !manifest.signed_and_trusted && !self.allow_untrusted {
            return Err(NexusError::Unsupported(format!(
                "untrusted plugin '{}' denied (fail-closed sandbox policy)",
                manifest.id
            )));
        }
        for cap in &manifest.requested_capabilities {
            if !self.allowed_capabilities.contains(cap) {
                return Err(NexusError::Unauthorized(format!(
                    "plugin '{}' requested disallowed capability {cap:?}",
                    manifest.id
                )));
            }
        }
        if manifest.requested_quota.max_memory_bytes > self.max_quota.max_memory_bytes
            || manifest.requested_quota.max_execution_ms > self.max_quota.max_execution_ms
            || manifest.requested_quota.max_fuel > self.max_quota.max_fuel
        {
            return Err(NexusError::validation(format!(
                "plugin '{}' requested quota exceeds sandbox limits",
                manifest.id
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use nexus_types::ErrorCode;

    use super::*;

    fn sample_manifest(trusted: bool) -> PluginManifest {
        PluginManifest {
            id: "health-badge".to_string(),
            version: "0.1.0".to_string(),
            sha256: "a".repeat(64),
            signed_and_trusted: trusted,
            requested_capabilities: vec![PluginCapability::ReadHealthSummary],
            requested_quota: PluginQuota::default(),
        }
    }

    #[test]
    fn denies_untrusted_plugins_disallowed_capabilities_and_excessive_quotas() {
        let policy = PluginSandboxPolicy::default();

        // Untrusted denied fail-closed.
        let untrusted = policy.admit(&sample_manifest(false));
        assert!(untrusted.is_err());
        if let Err(e) = untrusted {
            assert_eq!(e.code(), ErrorCode::Unsupported);
        }

        // Trusted with allowed capability passes.
        assert!(policy.admit(&sample_manifest(true)).is_ok());

        // Disallowed capability -> Unauthorized.
        let mut bad_cap = sample_manifest(true);
        bad_cap
            .requested_capabilities
            .push(PluginCapability::ProposeStrategyHint);
        let cap_err = policy.admit(&bad_cap);
        assert!(cap_err.is_err());
        if let Err(e) = cap_err {
            assert_eq!(e.code(), ErrorCode::Unauthorized);
        }

        // Excessive memory quota -> Validation.
        let mut bad_quota = sample_manifest(true);
        bad_quota.requested_quota.max_memory_bytes = 512 * 1024 * 1024;
        assert!(policy.admit(&bad_quota).is_err());
    }
}
