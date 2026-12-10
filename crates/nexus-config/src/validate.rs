use std::collections::HashSet;

use nexus_types::{CURRENT_SCHEMA_VERSION, NexusError};

use crate::schema::{BackendEntryConfig, DnsMode, NexusConfig};

/// Maximum accepted YAML configuration size (512 KiB) to prevent resource exhaustion.
pub const MAX_CONFIG_BYTES: usize = 512 * 1024;

/// Maximum number of explicit rule entries in v1 schema.
pub const MAX_RULE_ENTRIES: usize = 4096;

/// Parses YAML into `NexusConfig` and enforces both structural and semantic validation.
pub fn parse_and_validate(yaml: &str) -> Result<NexusConfig, NexusError> {
    if yaml.len() > MAX_CONFIG_BYTES {
        return Err(NexusError::validation(format!(
            "config exceeds maximum allowed size of {MAX_CONFIG_BYTES} bytes"
        )));
    }

    let config: NexusConfig = serde_yaml_ng::from_str(yaml)
        .map_err(|err| NexusError::validation(format!("invalid YAML schema: {err}")))?;

    validate_config(&config)?;
    Ok(config)
}

/// Validates semantic invariants on a parsed `NexusConfig`.
pub fn validate_config(config: &NexusConfig) -> Result<(), NexusError> {
    if config.schema_version != CURRENT_SCHEMA_VERSION {
        return Err(NexusError::Unsupported(format!(
            "unsupported schema_version {}; expected {CURRENT_SCHEMA_VERSION}",
            config.schema_version
        )));
    }

    validate_backend_entry("nexus_engine", &config.backends.nexus_engine)?;
    validate_backend_entry("zapret2", &config.backends.zapret2)?;
    validate_backend_entry("mihomo", &config.backends.mihomo)?;

    if config.plugins.allow_untrusted {
        return Err(NexusError::Unsupported(
            "plugins.allow_untrusted is disabled until plugin sandbox gate (F16-01) is verified"
                .to_string(),
        ));
    }

    if !config.memory.local_only {
        return Err(NexusError::Unsupported(
            "memory.local_only must remain true; remote network memory sync is unsupported"
                .to_string(),
        ));
    }

    if config.dns.mode == DnsMode::System && config.dns.modify_os_settings {
        return Err(NexusError::validation(
            "dns.modify_os_settings cannot be true when dns.mode is 'system'",
        ));
    }

    if config.rules.entries.len() > MAX_RULE_ENTRIES {
        return Err(NexusError::validation(format!(
            "rules.entries exceeds maximum of {MAX_RULE_ENTRIES}"
        )));
    }

    let mut seen_ids = HashSet::with_capacity(config.rules.entries.len());
    for (idx, rule) in config.rules.entries.iter().enumerate() {
        let trimmed_id = rule.id.trim();
        if trimmed_id.is_empty() {
            return Err(NexusError::validation(format!(
                "rules.entries[{idx}].id must not be empty"
            )));
        }
        if !seen_ids.insert(trimmed_id) {
            return Err(NexusError::validation(format!(
                "duplicate rule id '{trimmed_id}' at rules.entries[{idx}]"
            )));
        }

        let has_matcher = rule.domain.as_deref().is_some_and(|s| !s.trim().is_empty())
            || rule
                .domain_exact
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || rule
                .domain_keyword
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || rule
                .ip_cidr
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || rule.port.is_some()
            || rule
                .protocol
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || rule.app.as_deref().is_some_and(|s| !s.trim().is_empty())
            || rule
                .geosite
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || rule.geoip.as_deref().is_some_and(|s| !s.trim().is_empty());

        if !has_matcher {
            return Err(NexusError::validation(format!(
                "rule '{trimmed_id}' must specify at least one non-empty match field"
            )));
        }

        if let Some(proto) = rule.protocol.as_deref() {
            let p = proto.trim().to_ascii_lowercase();
            if p != "tcp" && p != "udp" {
                return Err(NexusError::validation(format!(
                    "rule '{trimmed_id}' has unsupported protocol '{proto}'; expected 'tcp' or 'udp'"
                )));
            }
        }
    }

    Ok(())
}

fn validate_backend_entry(name: &str, entry: &BackendEntryConfig) -> Result<(), NexusError> {
    if let Some(manifest) = entry.verified_manifest.as_deref() {
        if !is_valid_sha256_hex(manifest) {
            return Err(NexusError::validation(format!(
                "backends.{name}.verified_manifest must be a 64-character lowercase hex SHA256 digest"
            )));
        }
    } else if entry.enabled {
        return Err(NexusError::validation(format!(
            "backends.{name} cannot be enabled without a verified_manifest SHA256"
        )));
    }
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
