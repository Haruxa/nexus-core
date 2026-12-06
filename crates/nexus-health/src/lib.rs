//! Read-only Doctor diagnostics and truthful health aggregation (`F09-01`).
//!
//! Security & truthfulness invariants:
//! - Strictly read-only: never modifies OS settings, services, drivers, or firewall rules.
//! - Distinguishes privilege insufficiency, missing/tampered binaries, backend conflicts, and
//!   unknown service health — never reports green `Healthy` without concrete evidence.

use std::time::{SystemTime, UNIX_EPOCH};

use nexus_backend::BackendRegistry;
use nexus_platform::{PrivilegeStatus, current_privilege_status};
use nexus_types::{
    BackendStatus, BackendTrustStatus, ServiceHealthObservation, ServiceHealthState,
};
use serde::{Deserialize, Serialize};

/// Severity of an individual Doctor diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Ok,
    Warning,
    Error,
    Unknown,
}

/// Machine-readable diagnostic check category (`F09-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCategory {
    Privileges,
    BackendManifest,
    BackendConflict,
    ServiceHealth,
}

/// Individual read-only diagnostic check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticItem {
    pub id: String,
    pub category: DiagnosticCategory,
    pub severity: DiagnosticSeverity,
    pub summary: String,
    pub evidence: String,
    pub remediation_hint: Option<String>,
}

/// Complete read-only Doctor report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub generated_at_unix_ms: u64,
    pub privilege_status: PrivilegeStatus,
    pub items: Vec<DiagnosticItem>,
    pub services: Vec<ServiceHealthObservation>,
}

/// Runs read-only diagnostics against the provided backend registry, privilege state, and
/// observed service health samples.
#[must_use]
pub fn run_doctor(
    registry: &BackendRegistry,
    observed_services: &[ServiceHealthObservation],
) -> DoctorReport {
    run_doctor_with_privileges(registry, current_privilege_status(), observed_services)
}

/// Deterministic variant accepting explicit `PrivilegeStatus` for thorough unit testing.
#[must_use]
pub fn run_doctor_with_privileges(
    registry: &BackendRegistry,
    privilege_status: PrivilegeStatus,
    observed_services: &[ServiceHealthObservation],
) -> DoctorReport {
    let mut items = Vec::new();
    let statuses = registry.statuses();

    // 1. Privilege check.
    let priv_item = match privilege_status {
        PrivilegeStatus::Elevated => DiagnosticItem {
            id: "privileges.broker".to_string(),
            category: DiagnosticCategory::Privileges,
            severity: DiagnosticSeverity::Ok,
            summary: "Elevated privileges available".to_string(),
            evidence: "current process token reports TokenIsElevated=1".to_string(),
            remediation_hint: None,
        },
        PrivilegeStatus::StandardUser => DiagnosticItem {
            id: "privileges.broker".to_string(),
            category: DiagnosticCategory::Privileges,
            severity: DiagnosticSeverity::Warning,
            summary: "Running as standard unprivileged user".to_string(),
            evidence: "TokenIsElevated=0; WinDivert/Zapret2 requires the elevated Windows broker"
                .to_string(),
            remediation_hint: Some(
                "Keep GUI unprivileged and connect to the elevated nexus-broker service"
                    .to_string(),
            ),
        },
        PrivilegeStatus::Unknown => DiagnosticItem {
            id: "privileges.broker".to_string(),
            category: DiagnosticCategory::Privileges,
            severity: DiagnosticSeverity::Unknown,
            summary: "Privilege status could not be determined".to_string(),
            evidence: "platform privilege probe returned Unknown".to_string(),
            remediation_hint: None,
        },
    };
    items.push(priv_item);

    // 2. Backend binary & manifest trust checks.
    if statuses.is_empty() {
        items.push(DiagnosticItem {
            id: "backend.none".to_string(),
            category: DiagnosticCategory::BackendManifest,
            severity: DiagnosticSeverity::Warning,
            summary: "No data-plane backends registered".to_string(),
            evidence: "BackendRegistry contains 0 adapters".to_string(),
            remediation_hint: Some(
                "Stage a verified Zapret2 / Flowseal 2.0.0 manifest before starting core"
                    .to_string(),
            ),
        });
    } else {
        for st in &statuses {
            items.push(diagnose_backend(st));
        }
    }

    // 3. Conflict detection: warn if multiple packet-intercepting backends are simultaneously available
    // without validated Hybrid ownership (F04-02 gate).
    let available_count = statuses.iter().filter(|s| s.available).count();
    if available_count > 1 {
        items.push(DiagnosticItem {
            id: "backend.conflict.multi_interceptor".to_string(),
            category: DiagnosticCategory::BackendConflict,
            severity: DiagnosticSeverity::Warning,
            summary: "Multiple backends available; Hybrid ownership not yet validated".to_string(),
            evidence: format!("{available_count} backends report available=true"),
            remediation_hint: Some(
                "Activate only one backend at a time until F04-02 Hybrid conflict gate passes"
                    .to_string(),
            ),
        });
    }

    // 4. Service health truthfulness check: missing samples must remain Unknown.
    if observed_services.is_empty() {
        items.push(DiagnosticItem {
            id: "health.services.no_samples".to_string(),
            category: DiagnosticCategory::ServiceHealth,
            severity: DiagnosticSeverity::Unknown,
            summary: "No service health probes have been recorded yet".to_string(),
            evidence: "0 health observations; status is Unknown (never assumed Healthy)"
                .to_string(),
            remediation_hint: None,
        });
    } else {
        for obs in observed_services {
            let sev = match obs.state {
                ServiceHealthState::Healthy => DiagnosticSeverity::Ok,
                ServiceHealthState::Degraded => DiagnosticSeverity::Warning,
                ServiceHealthState::Unavailable => DiagnosticSeverity::Error,
                ServiceHealthState::Unknown | ServiceHealthState::Checking => {
                    DiagnosticSeverity::Unknown
                }
            };
            items.push(DiagnosticItem {
                id: format!("health.service.{}", obs.service_id),
                category: DiagnosticCategory::ServiceHealth,
                severity: sev,
                summary: format!("Service '{}' state: {:?}", obs.service_id, obs.state),
                evidence: obs
                    .evidence
                    .clone()
                    .unwrap_or_else(|| "no probe evidence recorded".to_string()),
                remediation_hint: None,
            });
        }
    }

    DoctorReport {
        generated_at_unix_ms: now_unix_ms(),
        privilege_status,
        items,
        services: observed_services.to_vec(),
    }
}

fn diagnose_backend(st: &BackendStatus) -> DiagnosticItem {
    let (severity, summary, hint) = match st.trust {
        BackendTrustStatus::Verified if st.available => (
            DiagnosticSeverity::Ok,
            format!("Backend {:?} verified and ready", st.id),
            None,
        ),
        BackendTrustStatus::Missing => (
            DiagnosticSeverity::Error,
            format!("Backend {:?} binaries or scripts are missing", st.id),
            Some("Stage the pinned upstream release and verify SHA256 hashes".to_string()),
        ),
        BackendTrustStatus::Tampered => (
            DiagnosticSeverity::Error,
            format!(
                "Backend {:?} failed SHA256 integrity verification (TAMPERED)",
                st.id
            ),
            Some(
                "Re-download from pinned official upstream release; do not execute tampered files"
                    .to_string(),
            ),
        ),
        BackendTrustStatus::Unverified | BackendTrustStatus::Verified => (
            DiagnosticSeverity::Warning,
            format!("Backend {:?} is not verified or unavailable", st.id),
            Some("Verify backend manifest before enabling".to_string()),
        ),
    };

    DiagnosticItem {
        id: format!("backend.{:?}", st.id).to_ascii_lowercase(),
        category: DiagnosticCategory::BackendManifest,
        severity,
        summary,
        evidence: format!(
            "version={:?}, trust={:?}, available={}, reason={:?}",
            st.version, st.trust, st.available, st.reason
        ),
        remediation_hint: hint,
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_standard_user_missing_backends_and_unknown_health() {
        let reg = BackendRegistry::new();
        let report = run_doctor_with_privileges(&reg, PrivilegeStatus::StandardUser, &[]);

        assert_eq!(report.privilege_status, PrivilegeStatus::StandardUser);
        assert!(report.items.iter().any(|i| {
            i.category == DiagnosticCategory::Privileges
                && i.severity == DiagnosticSeverity::Warning
        }));
        assert!(report.items.iter().any(|i| {
            i.category == DiagnosticCategory::BackendManifest
                && i.severity == DiagnosticSeverity::Warning
        }));
        assert!(report.items.iter().any(|i| {
            i.category == DiagnosticCategory::ServiceHealth
                && i.severity == DiagnosticSeverity::Unknown
        }));
        // Never reports Ok/Healthy when no evidence exists.
        assert!(!report.items.iter().any(|i| {
            i.category == DiagnosticCategory::ServiceHealth && i.severity == DiagnosticSeverity::Ok
        }));
    }

    #[test]
    fn reports_service_unknown_vs_unavailable_truthfully() {
        let reg = BackendRegistry::new();
        let obs = vec![
            ServiceHealthObservation::unknown("discord"),
            ServiceHealthObservation {
                service_id: "youtube".to_string(),
                state: ServiceHealthState::Unavailable,
                observed_at_unix_ms: Some(1_700_000_000_000),
                evidence: Some("TLS handshake timed out after 3000ms".to_string()),
            },
        ];
        let report = run_doctor_with_privileges(&reg, PrivilegeStatus::Elevated, &obs);

        assert!(report.items.iter().any(|i| {
            i.id == "health.service.discord" && i.severity == DiagnosticSeverity::Unknown
        }));
        assert!(report.items.iter().any(|i| {
            i.id == "health.service.youtube" && i.severity == DiagnosticSeverity::Error
        }));
    }
}
