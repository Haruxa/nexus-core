//! Gaming Guard (`F10-01`): explicit opt-in exclusion profiles and truthful capability checks.
//!
//! Safety invariants:
//! - Opt-in (`enabled: false` by default).
//! - Never interacts with, injects into, or evades anti-cheat drivers/processes.
//! - Explicitly flags unsupported per-app attribution when the active backend lacks `MatchField::App`.

use nexus_config::{RuleAction, RuleEntry};
use nexus_types::{BackendCapabilities, MatchField};
use serde::{Deserialize, Serialize};

/// Single user-defined gaming exclusion rule (routes matching traffic to `Direct`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GamingExclusion {
    pub id: String,
    pub domain: Option<String>,
    pub ip_cidr: Option<String>,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub app: Option<String>,
}

/// Opt-in Gaming Guard configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GamingGuardConfig {
    pub enabled: bool,
    pub exclusions: Vec<GamingExclusion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GamingGuardWarning {
    pub exclusion_id: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledGamingGuard {
    pub active: bool,
    pub direct_rules: Vec<RuleEntry>,
    pub warnings: Vec<GamingGuardWarning>,
}

/// Compiles opt-in Gaming Guard exclusions into highest-priority `RuleAction::Direct` rules
/// while honestly surfacing any unsupported per-app attribution warnings.
#[must_use]
pub fn compile_gaming_guard(
    cfg: &GamingGuardConfig,
    backend_caps: &BackendCapabilities,
) -> CompiledGamingGuard {
    if !cfg.enabled {
        return CompiledGamingGuard {
            active: false,
            direct_rules: Vec::new(),
            warnings: Vec::new(),
        };
    }

    let mut direct_rules = Vec::new();
    let mut warnings = Vec::new();

    for ex in &cfg.exclusions {
        if ex.app.is_some() && !backend_caps.supports_match_field(MatchField::App) {
            warnings.push(GamingGuardWarning {
                exclusion_id: ex.id.clone(),
                code: "UNSUPPORTED_APP_ATTRIBUTION".to_string(),
                message: format!(
                    "exclusion '{}' specifies app matching, which is unsupported by current backend; per-app exclusion skipped",
                    ex.id
                ),
            });
            // If no fallback network matcher (domain/ip/port) is present, do not emit a broken rule.
            if ex.domain.is_none() && ex.ip_cidr.is_none() && ex.port.is_none() {
                continue;
            }
        }

        direct_rules.push(RuleEntry {
            id: format!("gaming-guard:{}", ex.id),
            action: RuleAction::Direct,
            domain: ex.domain.clone(),
            ip_cidr: ex.ip_cidr.clone(),
            port: ex.port,
            protocol: ex.protocol.clone(),
            app: if backend_caps.supports_match_field(MatchField::App) {
                ex.app.clone()
            } else {
                None
            },
            ..RuleEntry::default()
        });
    }

    CompiledGamingGuard {
        active: true,
        direct_rules,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use nexus_types::{ReloadScope, RoutingMode};

    use super::*;

    fn zapret2_caps() -> BackendCapabilities {
        BackendCapabilities {
            platform: "windows-x64".to_string(),
            match_fields: vec![
                MatchField::Domain,
                MatchField::IpCidr,
                MatchField::Port,
                MatchField::Protocol,
            ],
            routing_modes: vec![RoutingMode::PacketDesync],
            reload_scope: ReloadScope::RestartRequired,
            stats_available: false,
            requires_elevation: true,
        }
    }

    #[test]
    fn opt_in_default_is_disabled_and_unsupported_app_attribution_is_reported() {
        let disabled = compile_gaming_guard(&GamingGuardConfig::default(), &zapret2_caps());
        assert!(!disabled.active);
        assert!(disabled.direct_rules.is_empty());

        let cfg = GamingGuardConfig {
            enabled: true,
            exclusions: vec![
                GamingExclusion {
                    id: "game-udp".to_string(),
                    domain: None,
                    ip_cidr: Some("198.51.100.0/24".to_string()),
                    port: Some(27015),
                    protocol: Some("udp".to_string()),
                    app: None,
                },
                GamingExclusion {
                    id: "game-exe-only".to_string(),
                    domain: None,
                    ip_cidr: None,
                    port: None,
                    protocol: None,
                    app: Some("cs2.exe".to_string()),
                },
            ],
        };

        let compiled = compile_gaming_guard(&cfg, &zapret2_caps());
        assert!(compiled.active);
        assert_eq!(compiled.direct_rules.len(), 1);
        assert_eq!(compiled.direct_rules[0].action, RuleAction::Direct);
        assert_eq!(compiled.warnings.len(), 1);
        assert_eq!(compiled.warnings[0].code, "UNSUPPORTED_APP_ATTRIBUTION");
    }
}
