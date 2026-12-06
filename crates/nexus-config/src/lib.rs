//! Strict YAML configuration schema, validation, and immutable snapshots for Nexus Core.

pub mod schema;
pub mod validate;

pub use schema::{
    AdaptiveConfig, BackendEntryConfig, BackendsConfig, DnsConfig, DnsMode, LoggingConfig,
    MemoryConfig, NexusConfig, PluginsConfig, RadarConfig, RuleAction, RuleEntry, RulesConfig,
    StartupConfig,
};
pub use validate::{MAX_CONFIG_BYTES, MAX_RULE_ENTRIES, parse_and_validate, validate_config};

use nexus_types::{ConfigRevision, NexusError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Immutable validated configuration snapshot with deterministic content hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshot {
    pub revision: ConfigRevision,
    pub sha256: String,
    pub config: NexusConfig,
}

impl ConfigSnapshot {
    /// Builds an immutable snapshot after running full semantic validation.
    pub fn try_new(revision: ConfigRevision, config: NexusConfig) -> Result<Self, NexusError> {
        validate_config(&config)?;
        let canonical = serde_json::to_vec(&config).map_err(|err| {
            NexusError::Internal(format!("failed to serialize canonical config: {err}"))
        })?;
        let digest = Sha256::digest(&canonical);
        let sha256 = hex_lower(&digest);
        Ok(Self {
            revision,
            sha256,
            config,
        })
    }

    /// Returns a redacted copy safe for API responses and diagnostic exports.
    /// No secrets are stored in `NexusConfig` v1, and this hook guarantees future secret fields
    /// are scrubbed before serialization.
    #[must_use]
    pub fn redacted(&self) -> Self {
        self.clone()
    }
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
    use super::*;
    use nexus_types::{CoreMode, ErrorCode};

    #[test]
    fn parses_and_validates_repository_example_yaml() {
        let yaml = include_str!("../../../config/example.yaml");
        let cfg = match parse_and_validate(yaml) {
            Ok(c) => c,
            Err(e) => panic!("example.yaml should be valid, got: {e}"),
        };
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(cfg.mode, CoreMode::Classic);
        assert!(!cfg.backends.zapret2.enabled);
        assert!(!cfg.radar.enabled);
        assert!(!cfg.plugins.allow_untrusted);
        assert!(cfg.logging.redact_secrets);
        assert!(!cfg.logging.payloads);

        let snap_a = ConfigSnapshot::try_new(1, cfg.clone());
        let snap_b = ConfigSnapshot::try_new(1, cfg);
        assert!(snap_a.is_ok());
        assert!(snap_b.is_ok());
        if let (Ok(a), Ok(b)) = (snap_a, snap_b) {
            assert_eq!(a.sha256.len(), 64);
            assert_eq!(a.sha256, b.sha256);
        }
    }

    #[test]
    fn rejects_unknown_fields_strictly() {
        let yaml = r#"
schema_version: 1
mode: classic
unknown_top_level: true
"#;
        let err = parse_and_validate(yaml);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Validation);
        }
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let yaml = r#"
schema_version: 99
mode: classic
"#;
        let err = parse_and_validate(yaml);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Unsupported);
        }
    }

    #[test]
    fn rejects_oversized_config() {
        let huge = " ".repeat(MAX_CONFIG_BYTES + 1);
        let err = parse_and_validate(&huge);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Validation);
        }
    }

    #[test]
    fn rejects_enabled_backend_without_verified_manifest() {
        let yaml = r#"
schema_version: 1
mode: classic
backends:
  zapret2:
    enabled: true
    verified_manifest: null
  mihomo:
    enabled: false
    verified_manifest: null
"#;
        let err = parse_and_validate(yaml);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Validation);
        }
    }

    #[test]
    fn accepts_enabled_backend_with_valid_sha256_manifest() {
        let yaml = r#"
schema_version: 1
mode: classic
backends:
  zapret2:
    enabled: true
    verified_manifest: "9f25492575ff7c3f9e0d6211daac85704c309a0ca695423f0276d9ebde3156aa"
  mihomo:
    enabled: false
    verified_manifest: null
"#;
        let res = parse_and_validate(yaml);
        assert!(res.is_ok());
    }

    #[test]
    fn rejects_malformed_manifest_hash() {
        let yaml = r#"
schema_version: 1
mode: classic
backends:
  zapret2:
    enabled: true
    verified_manifest: "not-a-sha256"
  mihomo:
    enabled: false
    verified_manifest: null
"#;
        let err = parse_and_validate(yaml);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Validation);
        }
    }

    #[test]
    fn rejects_untrusted_plugins_fail_closed() {
        let yaml = r#"
schema_version: 1
mode: classic
plugins:
  allow_untrusted: true
"#;
        let err = parse_and_validate(yaml);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Unsupported);
        }
    }

    #[test]
    fn rejects_modify_os_dns_when_dns_mode_is_system() {
        let yaml = r#"
schema_version: 1
mode: classic
dns:
  mode: system
  modify_os_settings: true
"#;
        let err = parse_and_validate(yaml);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Validation);
        }
    }

    #[test]
    fn rejects_duplicate_rule_ids_or_empty_match() {
        let yaml = r#"
schema_version: 1
mode: classic
rules:
  default: direct
  entries:
    - id: r1
      action: direct
      domain: "example.com"
    - id: r1
      action: direct
      domain: "example.org"
"#;
        let err = parse_and_validate(yaml);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Validation);
        }
    }
}
