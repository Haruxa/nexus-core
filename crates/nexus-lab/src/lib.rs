//! Packet Lab (`F14-01`): offline, deterministic synthetic replay with repeatable metrics.
//!
//! Privacy invariant: offline by default; no live production packet capture is performed.

use nexus_config::RuleAction;
use nexus_policy::{FlowInput, RuleEngine};
use nexus_types::NexusError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Single synthetic/sanitized packet fixture (no real user payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticPacketFixture {
    pub id: String,
    pub flow: FlowInput,
    pub expected_action: RuleAction,
}

/// Offline replay scenario composed exclusively of synthetic fixtures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayScenario {
    pub name: String,
    pub offline_only: bool,
    pub fixtures: Vec<SyntheticPacketFixture>,
}

/// Deterministic, repeatable replay report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    pub scenario_name: String,
    pub scenario_sha256: String,
    pub total_fixtures: usize,
    pub matched_expected: usize,
    pub mismatches: Vec<String>,
}

/// Runs an offline synthetic replay against a compiled `RuleEngine`.
pub fn run_offline_replay(
    scenario: &ReplayScenario,
    engine: &RuleEngine,
) -> Result<ReplayReport, NexusError> {
    if !scenario.offline_only {
        return Err(NexusError::Unsupported(
            "live production capture replay is disabled; Packet Lab operates offline-only by default".to_string(),
        ));
    }

    let canonical = serde_json::to_vec(scenario).map_err(|err| {
        NexusError::Internal(format!("failed to serialize replay scenario: {err}"))
    })?;
    let scenario_sha256 = hex_lower(&Sha256::digest(&canonical));

    let mut matched_expected = 0usize;
    let mut mismatches = Vec::new();

    for fx in &scenario.fixtures {
        let exp = engine.explain(&fx.flow);
        if exp.action == fx.expected_action {
            matched_expected += 1;
        } else {
            mismatches.push(format!(
                "fixture '{}': expected {:?}, got {:?} (rule={:?})",
                fx.id, fx.expected_action, exp.action, exp.matched_rule_id
            ));
        }
    }

    Ok(ReplayReport {
        scenario_name: scenario.name.clone(),
        scenario_sha256,
        total_fixtures: scenario.fixtures.len(),
        matched_expected,
        mismatches,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use nexus_config::{RuleEntry, RulesConfig};

    use super::*;

    #[test]
    fn offline_synthetic_replay_is_repeatable_and_rejects_live_capture_mode() {
        let cfg = RulesConfig {
            default: RuleAction::Direct,
            entries: vec![RuleEntry {
                id: "yt".to_string(),
                action: RuleAction::Zapret2,
                domain: Some("youtube.com".to_string()),
                ip_cidr: None,
                port: Some(443),
                protocol: Some("tcp".to_string()),
                app: None,
            }],
        };
        let engine = match RuleEngine::compile(&cfg, None) {
            Ok(e) => e,
            Err(e) => panic!("compile failed: {e}"),
        };

        let scenario = ReplayScenario {
            name: "synthetic-baseline".to_string(),
            offline_only: true,
            fixtures: vec![
                SyntheticPacketFixture {
                    id: "f1".to_string(),
                    flow: FlowInput {
                        domain: Some("www.youtube.com".to_string()),
                        ip: None,
                        port: Some(443),
                        protocol: Some("tcp".to_string()),
                        app: None,
                    },
                    expected_action: RuleAction::Zapret2,
                },
                SyntheticPacketFixture {
                    id: "f2".to_string(),
                    flow: FlowInput {
                        domain: Some("example.org".to_string()),
                        ip: None,
                        port: Some(443),
                        protocol: Some("tcp".to_string()),
                        app: None,
                    },
                    expected_action: RuleAction::Direct,
                },
            ],
        };

        let r1 = match run_offline_replay(&scenario, &engine) {
            Ok(r) => r,
            Err(e) => panic!("replay 1 failed: {e}"),
        };
        let r2 = match run_offline_replay(&scenario, &engine) {
            Ok(r) => r,
            Err(e) => panic!("replay 2 failed: {e}"),
        };
        assert_eq!(r1, r2);
        assert_eq!(r1.matched_expected, 2);
        assert!(r1.mismatches.is_empty());

        let mut live_scenario = scenario;
        live_scenario.offline_only = false;
        assert!(run_offline_replay(&live_scenario, &engine).is_err());
    }
}
