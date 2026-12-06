use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use nexus_types::{BackendTrustStatus, NexusError};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::manifest::VerifiedManifest;
use crate::privileges::{PrivilegeStatus, current_privilege_status};
#[cfg(windows)]
use crate::windows_job::WinJobObject;

/// Default Windows Named Pipe path for the privileged broker (`ADR-0002`).
pub const DEFAULT_WINDOWS_PIPE: &str = r"\\.\pipe\nexus-core-broker-v1";

/// Maximum number of recent stdout/stderr lines kept in bounded memory.
const MAX_RECENT_LOG_LINES: usize = 128;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Allowlisted launch specification passed to a `ProcessBroker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchSpec {
    pub root_dir: PathBuf,
    pub executable_rel: String,
    pub working_dir_rel: String,
    pub args: Vec<String>,
    pub manifest: VerifiedManifest,
    pub readiness_marker: Option<String>,
    pub readiness_timeout: Duration,
    /// When set, if the process stays alive without exiting for this duration even though
    /// stdout remained block-buffered on a pipe (e.g. Cygwin `winws2.exe`), treat startup as ready.
    #[serde(default)]
    pub allow_alive_fallback_after: Option<Duration>,
    pub require_elevation: bool,
}

/// Snapshot of a broker-managed process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerProcessState {
    pub running: bool,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub recent_stdout: Vec<String>,
    pub recent_stderr: Vec<String>,
}

/// Trait abstracting the privileged process broker (local in-process or Windows Named Pipe client).
#[async_trait]
pub trait ProcessBroker: Send + Sync {
    fn privilege_status(&self) -> PrivilegeStatus;
    async fn launch(&self, spec: LaunchSpec) -> Result<u32, NexusError>;
    async fn status(&self) -> Result<BrokerProcessState, NexusError>;
    async fn stop(&self) -> Result<(), NexusError>;
}

struct ManagedChild {
    child: Child,
    pid: u32,
    #[cfg(windows)]
    job: WinJobObject,
    stdout_buf: Arc<Mutex<VecDeque<String>>>,
    stderr_buf: Arc<Mutex<VecDeque<String>>>,
}

/// Local process broker that verifies manifests, checks elevation, spawns processes directly
/// without a shell, attaches them to a Windows `KILL_ON_JOB_CLOSE` Job Object, and captures
/// bounded stdout/stderr.
#[derive(Default)]
pub struct LocalProcessBroker {
    managed: Mutex<Option<ManagedChild>>,
    last_stdout: Arc<Mutex<VecDeque<String>>>,
    last_stderr: Arc<Mutex<VecDeque<String>>>,
    last_exit_code: Mutex<Option<i32>>,
}

impl std::fmt::Debug for LocalProcessBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalProcessBroker").finish_non_exhaustive()
    }
}

impl LocalProcessBroker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ProcessBroker for LocalProcessBroker {
    fn privilege_status(&self) -> PrivilegeStatus {
        current_privilege_status()
    }

    async fn launch(&self, spec: LaunchSpec) -> Result<u32, NexusError> {
        if spec.require_elevation && self.privilege_status() != PrivilegeStatus::Elevated {
            return Err(NexusError::Unauthorized(
                "elevated privileges (Administrator / SeLoadDriverPrivilege) are required to launch this backend".to_string(),
            ));
        }

        // Defense in depth: re-verify manifest inside broker before spawning.
        let report = spec.manifest.verify_dir(&spec.root_dir)?;
        if report.trust != BackendTrustStatus::Verified {
            return Err(NexusError::validation(format!(
                "manifest verification failed (trust={:?}, missing={:?}, tampered={:?})",
                report.trust, report.missing_files, report.tampered_files
            )));
        }

        let canonical_root = std::fs::canonicalize(&spec.root_dir).map_err(|err| {
            NexusError::validation(format!(
                "cannot canonicalize backend root '{}': {err}",
                spec.root_dir.display()
            ))
        })?;
        let exe_path =
            std::fs::canonicalize(canonical_root.join(&spec.executable_rel)).map_err(|err| {
                NexusError::validation(format!(
                    "cannot canonicalize executable '{}': {err}",
                    spec.executable_rel
                ))
            })?;
        if !exe_path.starts_with(&canonical_root) {
            return Err(NexusError::validation(
                "executable escapes approved backend root",
            ));
        }

        let work_dir =
            std::fs::canonicalize(canonical_root.join(&spec.working_dir_rel)).map_err(|err| {
                NexusError::validation(format!(
                    "cannot canonicalize working directory '{}': {err}",
                    spec.working_dir_rel
                ))
            })?;
        if !work_dir.starts_with(&canonical_root) {
            return Err(NexusError::validation(
                "working directory escapes approved backend root",
            ));
        }

        let mut guard = self.managed.lock().await;
        if let Some(existing) = guard.as_mut()
            && existing.child.try_wait().ok().flatten().is_none()
        {
            return Err(NexusError::Conflict(format!(
                "broker already owns running process pid={}",
                existing.pid
            )));
        }

        let spawn_exe = strip_windows_verbatim_prefix(&exe_path);
        let spawn_cwd = strip_windows_verbatim_prefix(&work_dir);

        let mut cmd = Command::new(&spawn_exe);
        cmd.args(&spec.args)
            .current_dir(&spawn_cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|err| {
            NexusError::BackendUnavailable(format!("failed to spawn backend process: {err}"))
        })?;

        let pid = child.id().ok_or_else(|| {
            NexusError::Internal("spawned process did not expose a PID".to_string())
        })?;

        #[cfg(windows)]
        let job = {
            let job = WinJobObject::new_kill_on_close()?;
            if let Err(err) = job.assign_pid(pid) {
                let _ = child.kill().await;
                return Err(err);
            }
            job
        };

        let stdout_buf = Arc::clone(&self.last_stdout);
        let stderr_buf = Arc::clone(&self.last_stderr);
        {
            let mut out = stdout_buf.lock().await;
            out.clear();
            out.push_back(format!(
                "[nexus] launch pid={pid} exe={} cwd={} args_count={}",
                spawn_exe.display(),
                spawn_cwd.display(),
                spec.args.len()
            ));
        }
        {
            let mut err = stderr_buf.lock().await;
            err.clear();
        }
        *self.last_exit_code.lock().await = None;

        let (ready_tx, mut ready_rx) = tokio::sync::oneshot::channel::<()>();
        let ready_tx = Arc::new(Mutex::new(Some(ready_tx)));

        if let Some(stdout) = child.stdout.take() {
            let buf = Arc::clone(&stdout_buf);
            let marker = spec.readiness_marker.clone();
            let tx = Arc::clone(&ready_tx);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(ref m) = marker
                        && line.to_ascii_lowercase().contains(&m.to_ascii_lowercase())
                        && let Some(sender) = tx.lock().await.take()
                    {
                        let _ = sender.send(());
                    }
                    push_bounded(&buf, line).await;
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let buf = Arc::clone(&stderr_buf);
            let marker = spec.readiness_marker.clone();
            let tx = Arc::clone(&ready_tx);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(ref m) = marker
                        && line.to_ascii_lowercase().contains(&m.to_ascii_lowercase())
                        && let Some(sender) = tx.lock().await.take()
                    {
                        let _ = sender.send(());
                    }
                    push_bounded(&buf, line).await;
                }
            });
        }

        *guard = Some(ManagedChild {
            child,
            pid,
            #[cfg(windows)]
            job,
            stdout_buf: Arc::clone(&stdout_buf),
            stderr_buf: Arc::clone(&stderr_buf),
        });
        drop(guard);

        if spec.readiness_marker.is_some() {
            let started = tokio::time::Instant::now();
            let mut ticker = tokio::time::interval(Duration::from_millis(100));
            loop {
                tokio::select! {
                    biased;
                    res = &mut ready_rx => {
                        match res {
                            Ok(()) => {
                                push_bounded(&stdout_buf, "[nexus] readiness marker observed".to_string()).await;
                                break;
                            }
                            Err(_) => {
                                // Pipe closed — allow brief flush of stderr/exit code.
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                let detail = self.collect_exit_details().await;
                                let _ = self.stop().await;
                                return Err(NexusError::BackendUnavailable(format!(
                                    "backend exited before reporting readiness ({detail})"
                                )));
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        // Check whether child exited early with an error code.
                        let exited = {
                            let mut g = self.managed.lock().await;
                            g.as_mut().and_then(|m| m.child.try_wait().ok().flatten())
                        };
                        if let Some(exit_status) = exited {
                            *self.last_exit_code.lock().await = exit_status.code();
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            let detail = self.collect_exit_details().await;
                            let _ = self.stop().await;
                            return Err(NexusError::BackendUnavailable(format!(
                                "backend exited early (code={:?}; {detail})",
                                exit_status.code()
                            )));
                        }

                        // Cygwin pipe-buffered stdout fallback: if process stayed alive past
                        // synchronous driver + Lua init stabilization window, confirm running.
                        if let Some(fallback_after) = spec.allow_alive_fallback_after
                            && started.elapsed() >= fallback_after
                        {
                            push_bounded(
                                &stdout_buf,
                                format!(
                                    "[nexus] process pid={pid} alive after {:?} stabilization (piped stdout buffered)",
                                    fallback_after
                                ),
                            )
                            .await;
                            break;
                        }

                        if started.elapsed() >= spec.readiness_timeout {
                            let detail = self.collect_exit_details().await;
                            let _ = self.stop().await;
                            return Err(NexusError::Timeout(format!(
                                "backend did not report readiness within {:?} ({detail})",
                                spec.readiness_timeout
                            )));
                        }
                    }
                }
            }
        }

        Ok(pid)
    }

    async fn status(&self) -> Result<BrokerProcessState, NexusError> {
        let mut guard = self.managed.lock().await;
        let Some(managed) = guard.as_mut() else {
            let recent_stdout = self.last_stdout.lock().await.iter().cloned().collect();
            let recent_stderr = self.last_stderr.lock().await.iter().cloned().collect();
            let exit_code = *self.last_exit_code.lock().await;
            return Ok(BrokerProcessState {
                running: false,
                pid: None,
                exit_code,
                recent_stdout,
                recent_stderr,
            });
        };

        let exit_status = managed
            .child
            .try_wait()
            .map_err(|err| NexusError::Internal(format!("try_wait failed: {err}")))?;
        let recent_stdout = managed.stdout_buf.lock().await.iter().cloned().collect();
        let recent_stderr = managed.stderr_buf.lock().await.iter().cloned().collect();

        match exit_status {
            None => Ok(BrokerProcessState {
                running: true,
                pid: Some(managed.pid),
                exit_code: None,
                recent_stdout,
                recent_stderr,
            }),
            Some(status) => {
                *self.last_exit_code.lock().await = status.code();
                Ok(BrokerProcessState {
                    running: false,
                    pid: Some(managed.pid),
                    exit_code: status.code(),
                    recent_stdout,
                    recent_stderr,
                })
            }
        }
    }

    async fn stop(&self) -> Result<(), NexusError> {
        let mut guard = self.managed.lock().await;
        let Some(mut managed) = guard.take() else {
            return Ok(());
        };

        #[cfg(windows)]
        {
            let _ = managed.job.terminate_all(0);
        }

        let _ = managed.child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(3), managed.child.wait()).await;
        push_bounded(
            &self.last_stdout,
            format!("[nexus] stopped process pid={}", managed.pid),
        )
        .await;
        Ok(())
    }
}

impl LocalProcessBroker {
    async fn collect_exit_details(&self) -> String {
        let stderr: Vec<String> = self.last_stderr.lock().await.iter().cloned().collect();
        if !stderr.is_empty() {
            return format!("stderr: {}", stderr.join(" | "));
        }
        let stdout: Vec<String> = self.last_stdout.lock().await.iter().cloned().collect();
        if !stdout.is_empty() {
            return format!("stdout: {}", stdout.join(" | "));
        }
        "no output captured".to_string()
    }
}

async fn push_bounded(buf: &Arc<Mutex<VecDeque<String>>>, line: String) {
    let mut guard = buf.lock().await;
    if guard.len() >= MAX_RECENT_LOG_LINES {
        guard.pop_front();
    }
    guard.push_back(line);
}

/// Strips the Windows extended-length verbatim prefix (`\\?\C:\...`) after security
/// canonicalization so Cygwin binaries (`winws2.exe`) receive a standard drive path
/// and can resolve relative `../lua/...` and `../lists/...` arguments cleanly.
#[must_use]
fn strip_windows_verbatim_prefix(path: &std::path::Path) -> PathBuf {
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
    use super::*;

    #[test]
    fn strips_windows_verbatim_drive_prefix_only_when_safe() {
        #[cfg(windows)]
        {
            let p = PathBuf::from(r"\\?\C:\Users\test\bin");
            assert_eq!(
                strip_windows_verbatim_prefix(&p),
                PathBuf::from(r"C:\Users\test\bin")
            );
            let unc = PathBuf::from(r"\\?\UNC\server\share");
            assert_eq!(strip_windows_verbatim_prefix(&unc), unc);
        }
        let normal = PathBuf::from("bin/winws2.exe");
        assert_eq!(strip_windows_verbatim_prefix(&normal), normal);
    }
}
