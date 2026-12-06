//! Independent Mihomo backend adapter (`F04-01`).
//!
//! Upstream pin (`third_party/source-manifest.md`):
//! - Repo: `https://github.com/MetaCubeX/mihomo`
//! - Tag: `v1.19.34` (`0455d0d28c4526937380505153e65a843d8612e8`)
//! - License: `GPL-3.0-only` (`LICENSE`)

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use nexus_backend::{BackendAdapter, BackendHealthReport, ReconcileOutcome, ReloadOutcome};
use nexus_config::ConfigSnapshot;
use nexus_platform::{LaunchSpec, ProcessBroker, VerifiedManifest};
use nexus_types::{
    BackendCapabilities, BackendId, BackendStatus, BackendTrustStatus, MatchField, NexusError,
    ReloadScope, RoutingMode,
};
use tokio::sync::RwLock;

/// Pinned upstream Mihomo release tag audited in F00-01.
pub const PINNED_MIHOMO_VERSION: &str = "v1.19.34";

/// Configuration for `MihomoAdapter`.
#[derive(Clone)]
pub struct MihomoAdapterConfig {
    pub root_dir: PathBuf,
    pub executable_rel: String,
    pub config_dir_rel: String,
    pub manifest: VerifiedManifest,
    /// Required loopback controller secret (never logged in Debug).
    pub controller_secret: String,
    pub controller_addr: String,
    pub readiness_timeout: Duration,
}

impl std::fmt::Debug for MihomoAdapterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MihomoAdapterConfig")
            .field("root_dir", &self.root_dir)
            .field("controller_addr", &self.controller_addr)
            .field("controller_secret", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Independent Mihomo subprocess adapter implementing `BackendAdapter`.
pub struct MihomoAdapter {
    cfg: MihomoAdapterConfig,
    broker: Arc<dyn ProcessBroker>,
    cached_trust: RwLock<BackendTrustStatus>,
}

impl std::fmt::Debug for MihomoAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MihomoAdapter")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl MihomoAdapter {
    pub fn new(cfg: MihomoAdapterConfig, broker: Arc<dyn ProcessBroker>) -> Self {
        let initial_trust = cfg
            .manifest
            .verify_dir(&cfg.root_dir)
            .map_or(BackendTrustStatus::Unverified, |r| r.trust);
        Self {
            cfg,
            broker,
            cached_trust: RwLock::new(initial_trust),
        }
    }

    async fn refresh_trust(&self) -> Result<BackendTrustStatus, NexusError> {
        let report = self.cfg.manifest.verify_dir(&self.cfg.root_dir)?;
        *self.cached_trust.write().await = report.trust;
        Ok(report.trust)
    }
}

#[async_trait]
impl BackendAdapter for MihomoAdapter {
    fn id(&self) -> BackendId {
        BackendId::Mihomo
    }

    fn version(&self) -> Option<String> {
        Some(self.cfg.manifest.backend_version.clone())
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            platform: "windows-x64".to_string(),
            match_fields: vec![
                MatchField::Domain,
                MatchField::IpCidr,
                MatchField::Port,
                MatchField::Protocol,
            ],
            routing_modes: vec![RoutingMode::Proxy, RoutingMode::Direct],
            reload_scope: ReloadScope::RestartRequired,
            stats_available: true,
            requires_elevation: false,
        }
    }

    fn status(&self) -> BackendStatus {
        let trust = self
            .cached_trust
            .try_read()
            .map_or(BackendTrustStatus::Unverified, |g| *g);
        let available = trust == BackendTrustStatus::Verified;
        BackendStatus {
            id: BackendId::Mihomo,
            version: self.version(),
            trust,
            available,
            reason: if available {
                None
            } else {
                Some(format!("{trust:?}"))
            },
        }
    }

    async fn validate(&self, snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
        // Require loopback-only controller address and non-empty auth secret.
        let addr = self.cfg.controller_addr.trim().to_ascii_lowercase();
        if !addr.starts_with("127.0.0.1:") && !addr.starts_with("localhost:") {
            return Err(NexusError::validation(format!(
                "mihomo controller_addr '{}' must be loopback-only (127.0.0.1:<port>)",
                self.cfg.controller_addr
            )));
        }
        if self.cfg.controller_secret.len() < 16 {
            return Err(NexusError::validation(
                "mihomo controller_secret must be at least 16 characters",
            ));
        }

        let expected_hash = snapshot
            .config
            .backends
            .mihomo
            .verified_manifest
            .as_deref()
            .ok_or_else(|| {
                NexusError::validation("backends.mihomo.verified_manifest is required")
            })?;
        let actual_hash = self.cfg.manifest.manifest_sha256()?;
        if expected_hash != actual_hash {
            return Err(NexusError::validation(
                "mihomo manifest SHA256 does not match config expectation",
            ));
        }

        let trust = self.refresh_trust().await?;
        if trust != BackendTrustStatus::Verified {
            return Err(NexusError::BackendUnavailable(format!(
                "mihomo files failed manifest verification (trust={trust:?})"
            )));
        }

        Ok(())
    }

    async fn prepare(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
        Ok(())
    }

    async fn start(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
        let spec = LaunchSpec {
            root_dir: self.cfg.root_dir.clone(),
            executable_rel: self.cfg.executable_rel.clone(),
            working_dir_rel: self.cfg.config_dir_rel.clone(),
            args: vec![
                "-d".to_string(),
                ".".to_string(),
                "-ext-ctl".to_string(),
                self.cfg.controller_addr.clone(),
            ],
            manifest: self.cfg.manifest.clone(),
            readiness_marker: Some("RESTful API listening".to_string()),
            readiness_timeout: self.cfg.readiness_timeout,
            allow_alive_fallback_after: None,
            require_elevation: false,
        };
        let _pid = self.broker.launch(spec).await?;
        Ok(())
    }

    async fn health(&self) -> Result<BackendHealthReport, NexusError> {
        let st = self.broker.status().await?;
        Ok(BackendHealthReport {
            alive: st.running,
            degraded: false,
            evidence: if st.running {
                format!("mihomo alive (pid={:?})", st.pid)
            } else {
                format!("mihomo stopped (exit_code={:?})", st.exit_code)
            },
            exit_code: st.exit_code,
        })
    }

    async fn stop(&self) -> Result<(), NexusError> {
        self.broker.stop().await
    }

    async fn reconcile(&self) -> Result<ReconcileOutcome, NexusError> {
        self.broker.stop().await?;
        Ok(ReconcileOutcome::Clean)
    }

    async fn reload(&self, _snapshot: &ConfigSnapshot) -> Result<ReloadOutcome, NexusError> {
        Err(NexusError::Unsupported(
            "mihomo live API reload not yet wired; staged restart required".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use nexus_config::NexusConfig;
    use nexus_platform::{BrokerProcessState, ManifestEntry, PrivilegeStatus, sha256_file};
    use nexus_types::ErrorCode;

    use super::*;

    struct DummyBroker;

    #[async_trait]
    impl ProcessBroker for DummyBroker {
        fn privilege_status(&self) -> PrivilegeStatus {
            PrivilegeStatus::StandardUser
        }

        async fn launch(&self, _spec: LaunchSpec) -> Result<u32, NexusError> {
            Ok(5555)
        }

        async fn status(&self) -> Result<BrokerProcessState, NexusError> {
            Ok(BrokerProcessState {
                running: false,
                pid: None,
                exit_code: None,
                recent_stdout: Vec::new(),
                recent_stderr: Vec::new(),
            })
        }

        async fn stop(&self) -> Result<(), NexusError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn enforces_loopback_controller_secret_and_manifest_verification() {
        let dir = std::env::temp_dir().join(format!("nexus-mihomo-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(dir.join("bin")).is_ok());
        assert!(std::fs::write(dir.join("bin/mihomo.exe"), b"synthetic-mihomo").is_ok());
        let hash = match sha256_file(&dir.join("bin/mihomo.exe")) {
            Ok(h) => h,
            Err(e) => panic!("hash failed: {e}"),
        };
        let manifest = VerifiedManifest {
            backend_version: PINNED_MIHOMO_VERSION.to_string(),
            entries: vec![ManifestEntry {
                relative_path: "bin/mihomo.exe".to_string(),
                sha256: hash,
            }],
        };
        let manifest_hash = match manifest.manifest_sha256() {
            Ok(h) => h,
            Err(e) => panic!("manifest hash failed: {e}"),
        };

        // Non-loopback controller address must be rejected.
        let bad_adapter = MihomoAdapter::new(
            MihomoAdapterConfig {
                root_dir: dir.clone(),
                executable_rel: "bin/mihomo.exe".to_string(),
                config_dir_rel: "bin".to_string(),
                manifest: manifest.clone(),
                controller_secret: "0123456789abcdef".to_string(),
                controller_addr: "0.0.0.0:9090".to_string(),
                readiness_timeout: Duration::from_secs(2),
            },
            Arc::new(DummyBroker),
        );

        let mut cfg = NexusConfig::default();
        cfg.backends.mihomo.enabled = true;
        cfg.backends.mihomo.verified_manifest = Some(manifest_hash);
        let snap = match ConfigSnapshot::try_new(1, cfg) {
            Ok(s) => s,
            Err(e) => panic!("config valid: {e}"),
        };

        let err = bad_adapter.validate(&snap).await;
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Validation);
        }

        // Loopback controller + valid secret + verified manifest succeeds.
        let good_adapter = MihomoAdapter::new(
            MihomoAdapterConfig {
                root_dir: dir.clone(),
                executable_rel: "bin/mihomo.exe".to_string(),
                config_dir_rel: "bin".to_string(),
                manifest,
                controller_secret: "0123456789abcdef".to_string(),
                controller_addr: "127.0.0.1:9090".to_string(),
                readiness_timeout: Duration::from_secs(2),
            },
            Arc::new(DummyBroker),
        );
        assert!(good_adapter.validate(&snap).await.is_ok());
        assert!(!format!("{good_adapter:?}").contains("0123456789abcdef"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
