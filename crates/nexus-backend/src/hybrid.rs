//! Hybrid mode resource ownership & conflict validator (`F04-02`).
//!
//! Safety invariants (`COMPATIBILITY.md`, `ARCHITECTURE.md`):
//! - Never launches two overlapping global packet interceptors (WinDivert + TUN).
//! - Rejects routing loops (e.g. Zapret2 intercepting Mihomo's local proxy port).
//! - Rejects any unvalidated combination with `Conflict` or `Unsupported`.

use nexus_types::NexusError;
use serde::{Deserialize, Serialize};

/// Declared resource ownership for Zapret2 (`winws2.exe`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zapret2Ownership {
    pub enabled: bool,
    pub windivert_tcp_ports: Vec<u16>,
    pub windivert_udp_ports: Vec<u16>,
}

/// Declared resource ownership for Mihomo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoOwnership {
    pub enabled: bool,
    /// When true, Mihomo owns a global TUN interface (conflicts with WinDivert!).
    pub tun_enabled: bool,
    /// Explicit local proxy port (e.g. mixed-port 7890 on 127.0.0.1).
    pub local_proxy_port: Option<u16>,
}

/// Proposed Hybrid activation plan to verify before launching backends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridActivationPlan {
    pub zapret2: Zapret2Ownership,
    pub mihomo: MihomoOwnership,
    /// Must be true only after isolated Windows VM verification of this exact combination.
    pub vm_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridValidationResult {
    pub safe_to_activate: bool,
    pub mode_summary: String,
    pub warnings: Vec<String>,
}

/// Validates that a Hybrid plan has single ownership per resource and zero interception loops.
pub fn validate_hybrid_plan(
    plan: &HybridActivationPlan,
) -> Result<HybridValidationResult, NexusError> {
    if !plan.zapret2.enabled && !plan.mihomo.enabled {
        return Ok(HybridValidationResult {
            safe_to_activate: true,
            mode_summary: "direct-only (no interceptors enabled)".to_string(),
            warnings: Vec::new(),
        });
    }

    if plan.zapret2.enabled && !plan.mihomo.enabled {
        return Ok(HybridValidationResult {
            safe_to_activate: true,
            mode_summary: "zapret2-only (single WinDivert owner)".to_string(),
            warnings: Vec::new(),
        });
    }

    if !plan.zapret2.enabled && plan.mihomo.enabled {
        return Ok(HybridValidationResult {
            safe_to_activate: true,
            mode_summary: if plan.mihomo.tun_enabled {
                "mihomo-only (single TUN owner)".to_string()
            } else {
                "mihomo-only (explicit local proxy)".to_string()
            },
            warnings: Vec::new(),
        });
    }

    // Both Zapret2 and Mihomo are enabled -> strict Hybrid conflict checks.
    if plan.mihomo.tun_enabled {
        return Err(NexusError::Conflict(
            "hybrid conflict: cannot run Zapret2 (WinDivert) and Mihomo TUN simultaneously (double global packet interception)".to_string(),
        ));
    }

    if let Some(proxy_port) = plan.mihomo.local_proxy_port
        && (plan.zapret2.windivert_tcp_ports.contains(&proxy_port)
            || plan.zapret2.windivert_udp_ports.contains(&proxy_port))
    {
        return Err(NexusError::Conflict(format!(
            "hybrid loop conflict: Zapret2 WinDivert filter overlaps Mihomo local proxy port {proxy_port}"
        )));
    }

    if !plan.vm_verified {
        return Err(NexusError::Unsupported(
            "hybrid Zapret2 + Mihomo explicit-proxy combination is not yet marked VM-verified on this platform".to_string(),
        ));
    }

    Ok(HybridValidationResult {
        safe_to_activate: true,
        mode_summary: "hybrid (Zapret2 WinDivert + Mihomo explicit local proxy, disjoint ports)"
            .to_string(),
        warnings: vec![
            "ensure applications using Mihomo explicit proxy do not route through conflicting system hooks".to_string(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use nexus_types::ErrorCode;

    use super::*;

    #[test]
    fn rejects_double_global_interception_and_port_loop_conflicts() {
        let double_intercept = HybridActivationPlan {
            zapret2: Zapret2Ownership {
                enabled: true,
                windivert_tcp_ports: vec![80, 443],
                windivert_udp_ports: vec![443],
            },
            mihomo: MihomoOwnership {
                enabled: true,
                tun_enabled: true,
                local_proxy_port: Some(7890),
            },
            vm_verified: true,
        };
        let err = validate_hybrid_plan(&double_intercept);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Conflict);
        }

        let port_loop = HybridActivationPlan {
            zapret2: Zapret2Ownership {
                enabled: true,
                windivert_tcp_ports: vec![443, 7890],
                windivert_udp_ports: vec![443],
            },
            mihomo: MihomoOwnership {
                enabled: true,
                tun_enabled: false,
                local_proxy_port: Some(7890),
            },
            vm_verified: true,
        };
        let err2 = validate_hybrid_plan(&port_loop);
        assert!(err2.is_err());
        if let Err(e) = err2 {
            assert_eq!(e.code(), ErrorCode::Conflict);
        }
    }

    #[test]
    fn rejects_unverified_hybrid_and_accepts_disjoint_vm_verified_hybrid() {
        let mut plan = HybridActivationPlan {
            zapret2: Zapret2Ownership {
                enabled: true,
                windivert_tcp_ports: vec![80, 443],
                windivert_udp_ports: vec![443],
            },
            mihomo: MihomoOwnership {
                enabled: true,
                tun_enabled: false,
                local_proxy_port: Some(7890),
            },
            vm_verified: false,
        };
        let unverified = validate_hybrid_plan(&plan);
        assert!(unverified.is_err());
        if let Err(e) = unverified {
            assert_eq!(e.code(), ErrorCode::Unsupported);
        }

        plan.vm_verified = true;
        let ok = validate_hybrid_plan(&plan);
        assert!(ok.is_ok());
    }
}
