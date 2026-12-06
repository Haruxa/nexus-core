use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use nexus_backend::{BackendAdapter, BackendHealthReport, ReconcileOutcome, ReloadOutcome};
use nexus_config::{ConfigSnapshot, RuleAction};
use nexus_platform::{LaunchSpec, PrivilegeStatus, ProcessBroker, VerifiedManifest};
use nexus_types::{
    BackendCapabilities, BackendId, BackendStatus, BackendTrustStatus, MatchField, NexusError,
    ReloadScope, RoutingMode,
};
use tokio::sync::RwLock;

use crate::ir::ImportedFlowsealProfile;

/// Exact stdout readiness line printed by `bol-van/zapret2` `v1.0.7` (`nfq2/nfqws.c` L913).
pub const ZAPRET2_READINESS_MARKER: &str = "windivert initialized";

/// Static configuration for constructing a `Zapret2Adapter`.
#[derive(Debug, Clone)]
pub struct Zapret2AdapterConfig {
    pub root_dir: PathBuf,
    pub manifest: VerifiedManifest,
    pub active_profile: ImportedFlowsealProfile,
    pub readiness_timeout: Duration,
}

/// Real `BackendAdapter` implementation for pinned `bol-van/zapret2` (`winws2.exe`).
///
/// Strictly enforces F00-02 capability boundaries:
/// - `ReloadScope::RestartRequired` (live reload returns `Unsupported`)
/// - `stats_available: false`
/// - No `MatchField::App` (rules targeting `zapret2` with `app` are rejected with `Unsupported`)
/// - Requires verified manifest and elevated Windows broker before launch
pub struct Zapret2Adapter {
    cfg: Zapret2AdapterConfig,
    broker: Arc<dyn ProcessBroker>,
    cached_trust: RwLock<BackendTrustStatus>,
}

impl std::fmt::Debug for Zapret2Adapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Zapret2Adapter")
            .field("root_dir", &self.cfg.root_dir)
            .field("version", &self.cfg.manifest.backend_version)
            .finish_non_exhaustive()
    }
}

impl Zapret2Adapter {
    /// Creates a new `Zapret2Adapter` and immediately performs a read-only manifest check.
    pub fn new(cfg: Zapret2AdapterConfig, broker: Arc<dyn ProcessBroker>) -> Self {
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
impl BackendAdapter for Zapret2Adapter {
    fn id(&self) -> BackendId {
        BackendId::Zapret2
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
                MatchField::L7,
                MatchField::Interface,
            ],
            routing_modes: vec![RoutingMode::PacketDesync],
            reload_scope: ReloadScope::RestartRequired,
            stats_available: false,
            requires_elevation: true,
        }
    }

    fn status(&self) -> BackendStatus {
        let trust = self
            .cached_trust
            .try_read()
            .map_or(BackendTrustStatus::Unverified, |g| *g);
        let available = trust == BackendTrustStatus::Verified;
        let reason = match trust {
            BackendTrustStatus::Verified => None,
            BackendTrustStatus::Missing => Some("MISSING_FILES".to_string()),
            BackendTrustStatus::Tampered => Some("MANIFEST_TAMPERED".to_string()),
            BackendTrustStatus::Unverified => Some("NOT_VERIFIED".to_string()),
        };
        BackendStatus {
            id: BackendId::Zapret2,
            version: self.version(),
            trust,
            available,
            reason,
        }
    }

    async fn validate(&self, snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
        // 1. Enforce capability boundaries: Zapret2 (WinDivert NETWORK layer) cannot match per-app/PID.
        for rule in &snapshot.config.rules.entries {
            if rule.action == RuleAction::Zapret2 && rule.app.is_some() {
                return Err(NexusError::Unsupported(format!(
                    "rule '{}' uses per-app matching, which is unsupported by zapret2 (WinDivert NETWORK layer has no PID attribution)",
                    rule.id
                )));
            }
        }

        // 2. Verify pinned manifest hash matches configuration expectation.
        let expected_hash = snapshot
            .config
            .backends
            .zapret2
            .verified_manifest
            .as_deref()
            .ok_or_else(|| {
                NexusError::validation("backends.zapret2.verified_manifest is required")
            })?;
        let actual_manifest_hash = self.cfg.manifest.manifest_sha256()?;
        if expected_hash != actual_manifest_hash {
            return Err(NexusError::validation(format!(
                "zapret2 manifest hash mismatch: config expects '{expected_hash}', loaded '{actual_manifest_hash}'"
            )));
        }

        // 3. Re-verify all files on disk.
        let trust = self.refresh_trust().await?;
        if trust != BackendTrustStatus::Verified {
            return Err(NexusError::BackendUnavailable(format!(
                "zapret2 files failed manifest verification (trust={trust:?})"
            )));
        }

        Ok(())
    }

    async fn prepare(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
        if self.broker.privilege_status() != PrivilegeStatus::Elevated {
            return Err(NexusError::Unauthorized(
                "zapret2 requires elevated Windows broker (Administrator / SeLoadDriverPrivilege)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    async fn start(&self, _snapshot: &ConfigSnapshot) -> Result<(), NexusError> {
        let runtime_args = resolve_runtime_args(&self.cfg.active_profile.args, &self.cfg.root_dir);
        let spec = LaunchSpec {
            root_dir: self.cfg.root_dir.clone(),
            executable_rel: self.cfg.active_profile.executable.clone(),
            working_dir_rel: self.cfg.active_profile.working_dir.clone(),
            args: runtime_args,
            manifest: self.cfg.manifest.clone(),
            readiness_marker: Some(ZAPRET2_READINESS_MARKER.to_string()),
            readiness_timeout: self.cfg.readiness_timeout,
            allow_alive_fallback_after: Some(Duration::from_millis(1500)),
            require_elevation: true,
        };
        let _pid = self.broker.launch(spec).await?;
        Ok(())
    }

    async fn health(&self) -> Result<BackendHealthReport, NexusError> {
        let st = self.broker.status().await?;
        let evidence = if st.running {
            format!("winws2.exe alive (pid={:?})", st.pid)
        } else if !st.recent_stderr.is_empty() {
            format!(
                "winws2.exe not running (exit_code={:?}); stderr: {}",
                st.exit_code,
                st.recent_stderr.join(" | ")
            )
        } else {
            format!("winws2.exe not running (exit_code={:?})", st.exit_code)
        };
        Ok(BackendHealthReport {
            alive: st.running,
            degraded: false,
            evidence,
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
            "zapret2 (winws2.exe) does not support live strategy/filter reload; staged restart required".to_string(),
        ))
    }

    async fn recent_logs(&self) -> (Vec<String>, Vec<String>) {
        match self.broker.status().await {
            Ok(st) => (st.recent_stdout, st.recent_stderr),
            Err(_) => (Vec::new(), Vec::new()),
        }
    }
}

/// Resolves root-relative Flowseal IR path flags (e.g. `--lua-init=@lua/blobs.lua`,
/// `--ipset-exclude=lists/ipset-exclude.txt`, `--hostlist=lists/list-general.txt`) into
/// clean absolute OS paths inside `root_dir` (matching Flowseal's `%LUA%`/`%LISTS%` expansion).
///
/// Why absolute paths instead of `../`: Cygwin (`cygwin1.dll` inside `bin/`) auto-mounts `bin/`
/// as `/usr/bin`, so POSIX `stat("../lists/...")` resolves to `/usr/lists/...` and fails, whereas
/// explicit drive-letter Windows paths (`C:\...\lists\...`) work identically in both `realpath_any`
/// and `stat`/`realpath`.
#[must_use]
pub fn resolve_runtime_args(args: &[String], root_dir: &std::path::Path) -> Vec<String> {
    const PATH_FLAGS: [&str; 5] = [
        "--lua-init=@",
        "--hostlist=",
        "--hostlist-exclude=",
        "--ipset=",
        "--ipset-exclude=",
    ];

    let clean_root =
        strip_verbatim(&std::fs::canonicalize(root_dir).unwrap_or_else(|_| root_dir.to_path_buf()));

    args.iter()
        .map(|arg| {
            for flag in PATH_FLAGS {
                if let Some(rel) = arg.strip_prefix(flag) {
                    let mut full = clean_root.clone();
                    for seg in rel
                        .split(['/', '\\'])
                        .filter(|s| !s.is_empty() && *s != ".")
                    {
                        full.push(seg);
                    }
                    return format!("{flag}{}", full.display());
                }
            }
            arg.clone()
        })
        .collect()
}

fn strip_verbatim(path: &std::path::Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str()
            && let Some(stripped) = raw.strip_prefix(r"\\?\")
            && stripped.as_bytes().get(1) == Some(&b':')
        {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use nexus_config::{NexusConfig, RuleEntry};
    use nexus_platform::{BrokerProcessState, ManifestEntry, sha256_file};
    use nexus_types::ErrorCode;

    use crate::{FlowsealImportOptions, import_bat_str};

    use super::*;

    struct TestBroker {
        privs: PrivilegeStatus,
        running: RwLock<bool>,
    }

    #[async_trait]
    impl ProcessBroker for TestBroker {
        fn privilege_status(&self) -> PrivilegeStatus {
            self.privs
        }

        async fn launch(&self, _spec: LaunchSpec) -> Result<u32, NexusError> {
            if self.privs != PrivilegeStatus::Elevated {
                return Err(NexusError::Unauthorized("not elevated".to_string()));
            }
            *self.running.write().await = true;
            Ok(4242)
        }

        async fn status(&self) -> Result<BrokerProcessState, NexusError> {
            let running = *self.running.read().await;
            Ok(BrokerProcessState {
                running,
                pid: if running { Some(4242) } else { None },
                exit_code: None,
                recent_stdout: vec!["windivert initialized. capture is started.".to_string()],
                recent_stderr: Vec::new(),
            })
        }

        async fn stop(&self) -> Result<(), NexusError> {
            *self.running.write().await = false;
            Ok(())
        }
    }

    fn setup_staged_dir(label: &str) -> (PathBuf, VerifiedManifest, ImportedFlowsealProfile) {
        let dir = std::env::temp_dir().join(format!(
            "nexus-zapret-adapter-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(dir.join("bin")).is_ok());
        assert!(std::fs::write(dir.join("bin/winws2.exe"), b"synthetic-non-exec-fixture").is_ok());
        let hash = match sha256_file(&dir.join("bin/winws2.exe")) {
            Ok(h) => h,
            Err(e) => panic!("hash failed: {e}"),
        };
        let manifest = VerifiedManifest {
            backend_version: "v1.0.7".to_string(),
            entries: vec![ManifestEntry {
                relative_path: "bin/winws2.exe".to_string(),
                sha256: hash,
            }],
        };
        let bat = include_str!("../../../tests/fixtures/flowseal-2.0.0/general.bat");
        let profile = match import_bat_str("general.bat", bat, &FlowsealImportOptions::default()) {
            Ok(p) => p,
            Err(e) => panic!("fixture must parse: {e}"),
        };
        (dir, manifest, profile)
    }

    #[tokio::test]
    async fn rejects_per_app_rule_and_live_reload_with_unsupported() {
        let (dir, manifest, profile) = setup_staged_dir("unsupported");
        let manifest_hash = match manifest.manifest_sha256() {
            Ok(h) => h,
            Err(e) => panic!("manifest hash: {e}"),
        };
        let broker = Arc::new(TestBroker {
            privs: PrivilegeStatus::Elevated,
            running: RwLock::new(false),
        });
        let adapter = Zapret2Adapter::new(
            Zapret2AdapterConfig {
                root_dir: dir.clone(),
                manifest,
                active_profile: profile,
                readiness_timeout: Duration::from_secs(2),
            },
            broker,
        );

        assert!(!adapter.capabilities().supports_match_field(MatchField::App));
        assert!(!adapter.capabilities().stats_available);
        assert_eq!(
            adapter.capabilities().reload_scope,
            ReloadScope::RestartRequired
        );

        let mut cfg = NexusConfig::default();
        cfg.backends.zapret2.enabled = true;
        cfg.backends.zapret2.verified_manifest = Some(manifest_hash);
        cfg.rules.entries.push(RuleEntry {
            id: "game-app".to_string(),
            action: RuleAction::Zapret2,
            domain: None,
            ip_cidr: None,
            port: None,
            protocol: None,
            app: Some("game.exe".to_string()),
        });
        let snap = match ConfigSnapshot::try_new(1, cfg) {
            Ok(s) => s,
            Err(e) => panic!("config valid: {e}"),
        };

        let val_err = adapter.validate(&snap).await;
        assert!(val_err.is_err());
        if let Err(e) = val_err {
            assert_eq!(e.code(), ErrorCode::Unsupported);
        }

        let reload_err = adapter.reload(&snap).await;
        assert!(reload_err.is_err());
        if let Err(e) = reload_err {
            assert_eq!(e.code(), ErrorCode::Unsupported);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn requires_elevation_and_detects_manifest_tamper() {
        let (dir, manifest, profile) = setup_staged_dir("privs");
        let manifest_hash = match manifest.manifest_sha256() {
            Ok(h) => h,
            Err(e) => panic!("manifest hash: {e}"),
        };
        let broker = Arc::new(TestBroker {
            privs: PrivilegeStatus::StandardUser,
            running: RwLock::new(false),
        });
        let adapter = Zapret2Adapter::new(
            Zapret2AdapterConfig {
                root_dir: dir.clone(),
                manifest,
                active_profile: profile,
                readiness_timeout: Duration::from_secs(2),
            },
            broker,
        );

        let mut cfg = NexusConfig::default();
        cfg.backends.zapret2.enabled = true;
        cfg.backends.zapret2.verified_manifest = Some(manifest_hash);
        let snap = match ConfigSnapshot::try_new(1, cfg) {
            Ok(s) => s,
            Err(e) => panic!("config valid: {e}"),
        };

        assert!(adapter.validate(&snap).await.is_ok());

        // Standard user must be rejected with Unauthorized during prepare.
        let prep_err = adapter.prepare(&snap).await;
        assert!(prep_err.is_err());
        if let Err(e) = prep_err {
            assert_eq!(e.code(), ErrorCode::Unauthorized);
        }

        // Tamper 1 byte -> validate must fail and status must become Tampered.
        assert!(std::fs::write(dir.join("bin/winws2.exe"), b"tampered-fixture").is_ok());
        assert!(adapter.validate(&snap).await.is_err());
        assert_eq!(adapter.status().trust, BackendTrustStatus::Tampered);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_root_relative_ir_paths_to_clean_absolute_paths() {
        let root = PathBuf::from(r"C:\NexusTest\flowseal");
        let ir_args = vec![
            "--lua-init=@lua/wssize-compensate.lua".to_string(),
            "--lua-init=@lua/blobs.lua".to_string(),
            "--hostlist=lists/list-general.txt".to_string(),
            "--ipset-exclude=lists/ipset-exclude-user.txt".to_string(),
            "--wf-tcp-out=80,443".to_string(),
        ];
        let resolved = resolve_runtime_args(&ir_args, &root);
        assert_eq!(
            resolved[0],
            format!(
                "--lua-init=@{}",
                root.join("lua").join("wssize-compensate.lua").display()
            )
        );
        assert_eq!(
            resolved[2],
            format!(
                "--hostlist={}",
                root.join("lists").join("list-general.txt").display()
            )
        );
        assert_eq!(
            resolved[3],
            format!(
                "--ipset-exclude={}",
                root.join("lists").join("ipset-exclude-user.txt").display()
            )
        );
        assert_eq!(resolved[4], "--wf-tcp-out=80,443");
    }
}
