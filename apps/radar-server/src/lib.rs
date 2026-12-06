//! Optional open-source Radar privacy-preserving telemetry schema & aggregator (`F15-01`).
//!
//! Privacy invariants (`SECURITY.md`, `ARCHITECTURE.md`):
//! - Disabled by default (`RadarConsent::default().opted_in == false`).
//! - Revoking consent immediately stops all submissions.
//! - Rejects any IP addresses, URLs, device identifiers, or free-form strings.
//! - Suppresses cohorts smaller than `MIN_COHORT_SIZE` (k-anonymity) when publishing aggregates.

use std::collections::HashMap;

use nexus_types::NexusError;
use serde::{Deserialize, Serialize};

/// Minimum sample count required before a coarse cohort can be published.
pub const MIN_COHORT_SIZE: u64 = 50;

/// Maximum retention window for aggregated cohort statistics (days).
pub const MAX_RETENTION_DAYS: u16 = 30;

/// Explicit local user consent state (default: opted out).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadarConsent {
    pub opted_in: bool,
    pub updated_at_unix_secs: u64,
}

impl RadarConsent {
    pub fn opt_in(&mut self, now_unix_secs: u64) {
        self.opted_in = true;
        self.updated_at_unix_secs = now_unix_secs;
    }

    pub fn revoke(&mut self, now_unix_secs: u64) {
        self.opted_in = false;
        self.updated_at_unix_secs = now_unix_secs;
    }
}

/// Strictly bounded, coarse, non-identifying Radar telemetry submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadarSubmission {
    /// Coarse region/ASN bucket (e.g. "RU-ASN-COARSE"), never an IP or user/device ID.
    pub coarse_cohort: String,
    pub backend_version: String,
    pub profile_key: String,
    pub probe_succeeded: bool,
}

impl RadarSubmission {
    /// Validates that no obvious PII (IP addresses, URLs, long arbitrary text) is present.
    pub fn validate(&self) -> Result<(), NexusError> {
        for (field, val) in [
            ("coarse_cohort", &self.coarse_cohort),
            ("backend_version", &self.backend_version),
            ("profile_key", &self.profile_key),
        ] {
            let t = val.trim();
            if t.is_empty() || t.len() > 48 {
                return Err(NexusError::validation(format!(
                    "radar field '{field}' must be 1..=48 characters"
                )));
            }
            if t.contains("://")
                || t.contains('@')
                || t.parse::<std::net::IpAddr>().is_ok()
                || !t
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err(NexusError::validation(format!(
                    "radar field '{field}' contains disallowed or identifying characters"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedCohortAggregate {
    pub coarse_cohort: String,
    pub profile_key: String,
    pub total_samples: u64,
    pub success_count: u64,
}

/// Privacy-preserving in-memory cohort aggregator enforcing `MIN_COHORT_SIZE`.
#[derive(Debug, Default)]
pub struct RadarAggregator {
    retention_days: u16,
    buckets: HashMap<(String, String), (u64, u64)>,
}

impl RadarAggregator {
    pub fn new(retention_days: u16) -> Result<Self, NexusError> {
        if retention_days == 0 || retention_days > MAX_RETENTION_DAYS {
            return Err(NexusError::validation(format!(
                "retention_days must be within 1..={MAX_RETENTION_DAYS}"
            )));
        }
        Ok(Self {
            retention_days,
            buckets: HashMap::new(),
        })
    }

    #[must_use]
    pub const fn retention_days(&self) -> u16 {
        self.retention_days
    }

    /// Ingests a submission ONLY if explicit user consent is active and payload passes validation.
    pub fn ingest(
        &mut self,
        consent: RadarConsent,
        submission: &RadarSubmission,
    ) -> Result<(), NexusError> {
        if !consent.opted_in {
            return Err(NexusError::Unauthorized(
                "radar telemetry is disabled (no explicit user consent)".to_string(),
            ));
        }
        submission.validate()?;
        let key = (
            submission.coarse_cohort.clone(),
            submission.profile_key.clone(),
        );
        let entry = self.buckets.entry(key).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        if submission.probe_succeeded {
            entry.1 = entry.1.saturating_add(1);
        }
        Ok(())
    }

    /// Publishes only cohorts meeting `MIN_COHORT_SIZE` to prevent re-identification.
    #[must_use]
    pub fn publish_aggregates(&self) -> Vec<PublishedCohortAggregate> {
        self.buckets
            .iter()
            .filter(|(_, (total, _))| *total >= MIN_COHORT_SIZE)
            .map(
                |((cohort, profile), &(total, ok))| PublishedCohortAggregate {
                    coarse_cohort: cohort.clone(),
                    profile_key: profile.clone(),
                    total_samples: total,
                    success_count: ok,
                },
            )
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_opt_in_revoke_pii_rejection_and_minimum_cohort_size() {
        let mut agg = match RadarAggregator::new(14) {
            Ok(a) => a,
            Err(e) => panic!("aggregator init failed: {e}"),
        };
        let mut consent = RadarConsent::default();
        assert!(!consent.opted_in);

        let valid_sub = RadarSubmission {
            coarse_cohort: "EU-WEST".to_string(),
            backend_version: "v1.0.7".to_string(),
            profile_key: "general".to_string(),
            probe_succeeded: true,
        };

        // Disabled by default -> rejected.
        assert!(agg.ingest(consent, &valid_sub).is_err());

        // Reject IP address in cohort field even when opted in.
        consent.opt_in(1000);
        let ip_sub = RadarSubmission {
            coarse_cohort: "192.0.2.1".to_string(),
            ..valid_sub.clone()
        };
        assert!(agg.ingest(consent, &ip_sub).is_err());

        // Below MIN_COHORT_SIZE -> suppressed from published aggregates.
        for _ in 0..(MIN_COHORT_SIZE - 1) {
            assert!(agg.ingest(consent, &valid_sub).is_ok());
        }
        assert!(agg.publish_aggregates().is_empty());

        // Reaching MIN_COHORT_SIZE -> published.
        assert!(agg.ingest(consent, &valid_sub).is_ok());
        let published = agg.publish_aggregates();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].total_samples, MIN_COHORT_SIZE);

        // Revoking consent immediately blocks further submissions.
        consent.revoke(2000);
        assert!(agg.ingest(consent, &valid_sub).is_err());
    }
}
