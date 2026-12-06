//! FastPath bounded classification cache (`F06-01`).
//!
//! Safety & correctness invariants:
//! - Strictly equivalent to uncached `RuleEngine::explain()`.
//! - Bounded entry count (`max_entries`), explicit TTL, and mandatory invalidation on
//!   `ConfigRevision` generation change.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nexus_config::RuleAction;
use nexus_types::ConfigRevision;

use crate::{FlowInput, RuleEngine};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastPathConfig {
    pub max_entries: usize,
    pub ttl: Duration,
}

impl Default for FastPathConfig {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            ttl: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    revision: ConfigRevision,
    domain: Option<String>,
    ip: Option<std::net::IpAddr>,
    port: Option<u16>,
    protocol: Option<String>,
    app: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct CacheValue {
    action: RuleAction,
    expires_at: Instant,
}

/// Generation-tagged bounded FastPath cache wrapping a compiled `RuleEngine`.
#[derive(Debug)]
pub struct FastPathRuleEngine {
    revision: ConfigRevision,
    engine: RuleEngine,
    cfg: FastPathConfig,
    cache: Mutex<HashMap<CacheKey, CacheValue>>,
}

impl FastPathRuleEngine {
    #[must_use]
    pub fn new(revision: ConfigRevision, engine: RuleEngine, cfg: FastPathConfig) -> Self {
        Self {
            revision,
            engine,
            cfg,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Replaces the engine on a new configuration generation and invalidates all stale entries.
    pub fn swap_generation(&mut self, new_revision: ConfigRevision, new_engine: RuleEngine) {
        self.revision = new_revision;
        self.engine = new_engine;
        if let Ok(mut guard) = self.cache.lock() {
            guard.clear();
        }
    }

    /// Classifies `flow` using the bounded generation-scoped cache while guaranteeing
    /// exact equivalence with `RuleEngine::explain()`.
    #[must_use]
    pub fn classify(&self, flow: &FlowInput) -> RuleAction {
        let key = CacheKey {
            revision: self.revision,
            domain: flow
                .domain
                .as_deref()
                .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase()),
            ip: flow.ip,
            port: flow.port,
            protocol: flow
                .protocol
                .as_deref()
                .map(|p| p.trim().to_ascii_lowercase()),
            app: flow.app.as_deref().map(|a| a.trim().to_ascii_lowercase()),
        };

        let now = Instant::now();
        if let Ok(mut guard) = self.cache.lock() {
            if let Some(val) = guard.get(&key) {
                if now < val.expires_at {
                    return val.action;
                }
                guard.remove(&key);
            }
        }

        let action = self.engine.explain(flow).action;

        if !self.cfg.ttl.is_zero()
            && self.cfg.max_entries > 0
            && let Ok(mut guard) = self.cache.lock()
        {
            if guard.len() >= self.cfg.max_entries {
                guard.retain(|_, v| now < v.expires_at);
                if guard.len() >= self.cfg.max_entries
                    && let Some(evict) = guard.keys().next().cloned()
                {
                    guard.remove(&evict);
                }
            }
            guard.insert(
                key,
                CacheValue {
                    action,
                    expires_at: now + self.cfg.ttl,
                },
            );
        }

        action
    }

    #[must_use]
    pub fn cache_len(&self) -> usize {
        self.cache.lock().map_or(0, |g| g.len())
    }
}

#[cfg(test)]
mod tests {
    use nexus_config::{RuleEntry, RulesConfig};

    use super::*;

    #[test]
    fn guarantees_equivalence_bounded_memory_and_generation_invalidation() {
        let cfg1 = RulesConfig {
            default: RuleAction::Direct,
            entries: vec![RuleEntry {
                id: "yt".to_string(),
                action: RuleAction::Zapret2,
                domain: Some("youtube.com".to_string()),
                ip_cidr: None,
                port: None,
                protocol: None,
                app: None,
            }],
        };
        let eng1 = match RuleEngine::compile(&cfg1, None) {
            Ok(e) => e,
            Err(e) => panic!("compile 1 failed: {e}"),
        };
        let mut fp = FastPathRuleEngine::new(
            1,
            eng1.clone(),
            FastPathConfig {
                max_entries: 2,
                ttl: Duration::from_secs(60),
            },
        );

        let f_yt = FlowInput {
            domain: Some("video.youtube.com".to_string()),
            ..FlowInput::default()
        };
        let f_other = FlowInput {
            domain: Some("example.org".to_string()),
            ..FlowInput::default()
        };
        let f_third = FlowInput {
            domain: Some("third.org".to_string()),
            ..FlowInput::default()
        };

        // Equivalence with uncached RuleEngine.
        assert_eq!(fp.classify(&f_yt), eng1.explain(&f_yt).action);
        assert_eq!(fp.classify(&f_yt), RuleAction::Zapret2);
        assert_eq!(fp.classify(&f_other), RuleAction::Direct);
        assert_eq!(fp.classify(&f_third), RuleAction::Direct);
        assert!(fp.cache_len() <= 2);

        // Generation swap invalidates cached decision for youtube.com.
        let cfg2 = RulesConfig {
            default: RuleAction::Direct,
            entries: vec![RuleEntry {
                id: "yt-block".to_string(),
                action: RuleAction::Block,
                domain: Some("youtube.com".to_string()),
                ip_cidr: None,
                port: None,
                protocol: None,
                app: None,
            }],
        };
        let eng2 = match RuleEngine::compile(&cfg2, None) {
            Ok(e) => e,
            Err(e) => panic!("compile 2 failed: {e}"),
        };
        fp.swap_generation(2, eng2);
        assert_eq!(fp.cache_len(), 0);
        assert_eq!(fp.classify(&f_yt), RuleAction::Block);
    }
}
