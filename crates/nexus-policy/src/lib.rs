//! Deterministic Rule Compiler & Explain engine (`F05-01`), Gaming Guard (`F10-01`),
//! and FastPath bounded classification cache (`F06-01`).
//!
//! Enforces:
//! - Strict first-match precedence with explicit fallback (`rules.default`).
//! - Validated CIDR (IPv4 & IPv6), domain suffix/exact matching, port, protocol, and app.
//! - Backend capability checks at compile time: unsupported match fields return `Unsupported`.

pub mod clash_import;
pub mod fastpath;
pub mod gaming;

pub use clash_import::{
    ClashExternalProvider, ClashImportOptions, ClashImportReport, convert_clash_yaml,
};
pub use fastpath::{FastPathConfig, FastPathRuleEngine};
pub use gaming::{
    CompiledGamingGuard, GamingExclusion, GamingGuardConfig, GamingGuardWarning,
    compile_gaming_guard,
};

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nexus_config::{RuleAction, RuleEntry, RulesConfig};
use nexus_types::{BackendCapabilities, MatchField, NexusError};
use serde::{Deserialize, Serialize};

/// Synthetic input describing a flow to be evaluated by `RuleEngine::explain`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowInput {
    pub domain: Option<String>,
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub app: Option<String>,
}

/// Trace of a single rule evaluation during `explain()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEvalTrace {
    pub rule_id: String,
    pub matched: bool,
    pub reason: String,
}

/// Full deterministic explanation for how a flow was classified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleExplanation {
    pub action: RuleAction,
    pub matched_rule_id: Option<String>,
    pub fallback_used: bool,
    pub trace: Vec<RuleEvalTrace>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CidrNet {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrNet {
    fn parse(raw: &str) -> Result<Self, NexusError> {
        let Some((ip_part, prefix_part)) = raw.trim().split_once('/') else {
            return Err(NexusError::validation(format!(
                "invalid CIDR '{raw}': missing '/prefix'"
            )));
        };
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| NexusError::validation(format!("invalid IP address in CIDR '{raw}'")))?;
        let prefix: u32 = prefix_part.parse().map_err(|_| {
            NexusError::validation(format!("invalid prefix length in CIDR '{raw}'"))
        })?;

        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(NexusError::validation(format!(
                        "IPv4 CIDR prefix {prefix} out of range (0..=32)"
                    )));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(NexusError::validation(format!(
                        "IPv6 CIDR prefix {prefix} out of range (0..=128)"
                    )));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            (Self::V4 { .. }, IpAddr::V6(_)) | (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    id: String,
    action: RuleAction,
    domain: Option<String>,
    cidr: Option<CidrNet>,
    port: Option<u16>,
    protocol: Option<String>,
    app: Option<String>,
}

/// Compiled, immutable first-match rule engine.
#[derive(Debug, Clone)]
pub struct RuleEngine {
    default_action: RuleAction,
    rules: Vec<CompiledRule>,
}

impl RuleEngine {
    /// Compiles `RulesConfig` and validates every rule against `target_caps` when provided.
    pub fn compile(
        config: &RulesConfig,
        target_caps: Option<&BackendCapabilities>,
    ) -> Result<Self, NexusError> {
        let mut compiled = Vec::with_capacity(config.entries.len());

        for entry in &config.entries {
            compiled.push(compile_entry(entry, target_caps)?);
        }

        Ok(Self {
            default_action: config.default,
            rules: compiled,
        })
    }

    /// Evaluates `flow` with strict first-match precedence and returns a complete trace.
    #[must_use]
    pub fn explain(&self, flow: &FlowInput) -> RuleExplanation {
        let mut trace = Vec::with_capacity(self.rules.len());
        let flow_domain = flow
            .domain
            .as_deref()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
        let flow_proto = flow
            .protocol
            .as_deref()
            .map(|p| p.trim().to_ascii_lowercase());
        let flow_app = flow.app.as_deref().map(|a| a.trim().to_ascii_lowercase());

        for rule in &self.rules {
            match eval_rule(
                rule,
                flow_domain.as_deref(),
                flow.ip,
                flow.port,
                flow_proto.as_deref(),
                flow_app.as_deref(),
            ) {
                Ok(()) => {
                    trace.push(RuleEvalTrace {
                        rule_id: rule.id.clone(),
                        matched: true,
                        reason: "all specified match fields matched".to_string(),
                    });
                    return RuleExplanation {
                        action: rule.action,
                        matched_rule_id: Some(rule.id.clone()),
                        fallback_used: false,
                        trace,
                    };
                }
                Err(reason) => {
                    trace.push(RuleEvalTrace {
                        rule_id: rule.id.clone(),
                        matched: false,
                        reason,
                    });
                }
            }
        }

        RuleExplanation {
            action: self.default_action,
            matched_rule_id: None,
            fallback_used: true,
            trace,
        }
    }
}

fn compile_entry(
    entry: &RuleEntry,
    caps: Option<&BackendCapabilities>,
) -> Result<CompiledRule, NexusError> {
    let id = entry.id.trim();
    if id.is_empty() {
        return Err(NexusError::validation("rule id must not be empty"));
    }

    let check_cap = |field: MatchField| -> Result<(), NexusError> {
        if let Some(c) = caps
            && entry.action == RuleAction::Zapret2
            && !c.supports_match_field(field)
        {
            return Err(NexusError::Unsupported(format!(
                "rule '{id}' requires match field {field:?}, which is unsupported by target backend"
            )));
        }
        Ok(())
    };

    let domain = if let Some(d) = entry.domain.as_deref() {
        check_cap(MatchField::Domain)?;
        let norm = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() || norm.contains(char::is_whitespace) {
            return Err(NexusError::validation(format!(
                "rule '{id}' has invalid domain '{d}'"
            )));
        }
        Some(norm)
    } else {
        None
    };

    let cidr = if let Some(c) = entry.ip_cidr.as_deref() {
        check_cap(MatchField::IpCidr)?;
        Some(CidrNet::parse(c)?)
    } else {
        None
    };

    if entry.port.is_some() {
        check_cap(MatchField::Port)?;
    }

    let protocol = if let Some(p) = entry.protocol.as_deref() {
        check_cap(MatchField::Protocol)?;
        let norm = p.trim().to_ascii_lowercase();
        if norm != "tcp" && norm != "udp" {
            return Err(NexusError::validation(format!(
                "rule '{id}' has unsupported protocol '{p}'"
            )));
        }
        Some(norm)
    } else {
        None
    };

    let app = if let Some(a) = entry.app.as_deref() {
        check_cap(MatchField::App)?;
        let norm = a.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Err(NexusError::validation(format!(
                "rule '{id}' has empty app matcher"
            )));
        }
        Some(norm)
    } else {
        None
    };

    if domain.is_none()
        && cidr.is_none()
        && entry.port.is_none()
        && protocol.is_none()
        && app.is_none()
    {
        return Err(NexusError::validation(format!(
            "rule '{id}' must define at least one match condition"
        )));
    }

    Ok(CompiledRule {
        id: id.to_string(),
        action: entry.action,
        domain,
        cidr,
        port: entry.port,
        protocol,
        app,
    })
}

fn eval_rule(
    rule: &CompiledRule,
    domain: Option<&str>,
    ip: Option<IpAddr>,
    port: Option<u16>,
    protocol: Option<&str>,
    app: Option<&str>,
) -> Result<(), String> {
    if let Some(expected_domain) = rule.domain.as_deref() {
        let Some(actual) = domain else {
            return Err("flow has no domain".to_string());
        };
        if !domain_matches(expected_domain, actual) {
            return Err(format!(
                "domain '{actual}' did not match '{expected_domain}'"
            ));
        }
    }

    if let Some(cidr) = rule.cidr {
        let Some(actual_ip) = ip else {
            return Err("flow has no IP".to_string());
        };
        if !cidr.contains(actual_ip) {
            return Err(format!("IP {actual_ip} outside CIDR"));
        }
    }

    if let Some(expected_port) = rule.port
        && port != Some(expected_port)
    {
        return Err(format!("port {port:?} != {expected_port}"));
    }

    if let Some(expected_proto) = rule.protocol.as_deref()
        && protocol != Some(expected_proto)
    {
        return Err(format!("protocol {protocol:?} != '{expected_proto}'"));
    }

    if let Some(expected_app) = rule.app.as_deref()
        && app != Some(expected_app)
    {
        return Err(format!("app {app:?} != '{expected_app}'"));
    }

    Ok(())
}

fn domain_matches(pattern: &str, domain: &str) -> bool {
    let bare = pattern.strip_prefix('.').unwrap_or(pattern);
    if domain == bare {
        return true;
    }
    domain.ends_with(&format!(".{bare}"))
}

// Keep unused imports clean for IPv4/IPv6 parse assertions.
const _: fn() -> (Ipv4Addr, Ipv6Addr) = || (Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST);

#[cfg(test)]
mod tests {
    use nexus_types::{ErrorCode, ReloadScope, RoutingMode};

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
    fn enforces_first_match_precedence_on_overlapping_cidr_and_domains() {
        let cfg = RulesConfig {
            default: RuleAction::Direct,
            entries: vec![
                RuleEntry {
                    id: "specific-sub".to_string(),
                    action: RuleAction::Direct,
                    domain: Some("ads.youtube.com".to_string()),
                    ip_cidr: None,
                    port: None,
                    protocol: None,
                    app: None,
                },
                RuleEntry {
                    id: "youtube-all".to_string(),
                    action: RuleAction::Zapret2,
                    domain: Some("youtube.com".to_string()),
                    ip_cidr: None,
                    port: None,
                    protocol: None,
                    app: None,
                },
                RuleEntry {
                    id: "specific-ip".to_string(),
                    action: RuleAction::Block,
                    domain: None,
                    ip_cidr: Some("10.0.1.0/24".to_string()),
                    port: None,
                    protocol: None,
                    app: None,
                },
                RuleEntry {
                    id: "broad-ip".to_string(),
                    action: RuleAction::Zapret2,
                    domain: None,
                    ip_cidr: Some("10.0.0.0/16".to_string()),
                    port: None,
                    protocol: None,
                    app: None,
                },
            ],
        };

        let engine = match RuleEngine::compile(&cfg, Some(&zapret2_caps())) {
            Ok(e) => e,
            Err(e) => panic!("compile failed: {e}"),
        };

        // Specific subdomain beats broad domain.
        let exp1 = engine.explain(&FlowInput {
            domain: Some("ads.youtube.com".to_string()),
            ..FlowInput::default()
        });
        assert_eq!(exp1.matched_rule_id.as_deref(), Some("specific-sub"));
        assert_eq!(exp1.action, RuleAction::Direct);
        assert!(!exp1.fallback_used);

        // Other subdomain matches youtube-all.
        let exp2 = engine.explain(&FlowInput {
            domain: Some("rr1.youtube.com".to_string()),
            ..FlowInput::default()
        });
        assert_eq!(exp2.matched_rule_id.as_deref(), Some("youtube-all"));
        assert_eq!(exp2.action, RuleAction::Zapret2);

        // Overlapping CIDR: /24 listed first wins over /16.
        let exp3 = engine.explain(&FlowInput {
            ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 42))),
            ..FlowInput::default()
        });
        assert_eq!(exp3.matched_rule_id.as_deref(), Some("specific-ip"));
        assert_eq!(exp3.action, RuleAction::Block);

        // Unmatched flow uses default fallback.
        let exp4 = engine.explain(&FlowInput {
            domain: Some("unrelated.example".to_string()),
            ..FlowInput::default()
        });
        assert!(exp4.fallback_used);
        assert_eq!(exp4.action, RuleAction::Direct);
    }

    #[test]
    fn rejects_unsupported_app_matcher_for_zapret2_at_compile_time() {
        let cfg = RulesConfig {
            default: RuleAction::Direct,
            entries: vec![RuleEntry {
                id: "game-app".to_string(),
                action: RuleAction::Zapret2,
                domain: None,
                ip_cidr: None,
                port: None,
                protocol: None,
                app: Some("valorant.exe".to_string()),
            }],
        };

        let err = RuleEngine::compile(&cfg, Some(&zapret2_caps()));
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Unsupported);
        }
    }
}
