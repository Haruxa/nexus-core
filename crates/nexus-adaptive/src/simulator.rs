use serde::{Deserialize, Serialize};

/// Deterministic guardrails preventing oscillation and unsafe switching (`F02-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdaptivePolicy {
    /// Minimum seconds between consecutive profile switches.
    pub cooldown_secs: u64,
    /// Minimum success-rate improvement (0.0..=1.0) required to switch away from current profile.
    pub hysteresis_margin: f64,
    /// Minimum observations required for a candidate before it can win.
    pub min_samples: u64,
    /// Maximum switches/experiments allowed within a rolling 1-hour window.
    pub max_experiments_per_hour: u32,
    /// When true, manual user selection always wins and automatic switching is suppressed.
    pub manual_override: bool,
}

impl Default for AdaptivePolicy {
    fn default() -> Self {
        Self {
            cooldown_secs: 300,
            hysteresis_margin: 0.15,
            min_samples: 5,
            max_experiments_per_hour: 4,
            manual_override: false,
        }
    }
}

/// Aggregated health observation for a candidate profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileObservation {
    pub profile_id: String,
    pub successes: u64,
    pub failures: u64,
    pub median_rtt_ms: Option<u32>,
}

impl ProfileObservation {
    #[must_use]
    pub const fn total_samples(&self) -> u64 {
        self.successes.saturating_add(self.failures)
    }

    /// Returns empirical success rate in `[0.0, 1.0]`, or `None` if no samples exist.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn success_rate(&self) -> Option<f64> {
        let total = self.total_samples();
        if total == 0 {
            None
        } else {
            Some(self.successes as f64 / total as f64)
        }
    }
}

/// Outcome of a single deterministic adaptation evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdaptationAction {
    KeepCurrent,
    SwitchProfile { to: String },
}

/// Auditable decision record with concrete evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptationDecision {
    pub action: AdaptationAction,
    pub reason: String,
    pub decided_at_unix_secs: u64,
}

/// Stateful deterministic controller tracking cooldown and rolling 1-hour switch budget.
#[derive(Debug)]
pub struct AdaptiveController {
    policy: AdaptivePolicy,
    current_profile: String,
    last_switch_unix_secs: Option<u64>,
    recent_switches_unix_secs: Vec<u64>,
}

impl AdaptiveController {
    #[must_use]
    pub fn new(policy: AdaptivePolicy, initial_profile: impl Into<String>) -> Self {
        Self {
            policy,
            current_profile: initial_profile.into(),
            last_switch_unix_secs: None,
            recent_switches_unix_secs: Vec::new(),
        }
    }

    #[must_use]
    pub fn current_profile(&self) -> &str {
        &self.current_profile
    }

    pub fn set_manual_override(&mut self, enabled: bool) {
        self.policy.manual_override = enabled;
    }

    /// Evaluates candidate observations deterministically at `now_unix_secs`.
    pub fn evaluate(
        &mut self,
        now_unix_secs: u64,
        observations: &[ProfileObservation],
    ) -> AdaptationDecision {
        if self.policy.manual_override {
            return AdaptationDecision {
                action: AdaptationAction::KeepCurrent,
                reason: "manual_override is active; automatic switching suppressed".to_string(),
                decided_at_unix_secs: now_unix_secs,
            };
        }

        // Enforce cooldown.
        if let Some(last) = self.last_switch_unix_secs
            && now_unix_secs.saturating_sub(last) < self.policy.cooldown_secs
        {
            return AdaptationDecision {
                action: AdaptationAction::KeepCurrent,
                reason: format!(
                    "cooldown active ({}s remaining)",
                    self.policy
                        .cooldown_secs
                        .saturating_sub(now_unix_secs.saturating_sub(last))
                ),
                decided_at_unix_secs: now_unix_secs,
            };
        }

        // Prune rolling 1-hour switch budget window.
        let window_start = now_unix_secs.saturating_sub(3600);
        self.recent_switches_unix_secs
            .retain(|&ts| ts >= window_start);
        if self.recent_switches_unix_secs.len() >= self.policy.max_experiments_per_hour as usize {
            return AdaptationDecision {
                action: AdaptationAction::KeepCurrent,
                reason: format!(
                    "hourly experiment budget exhausted ({}/{})",
                    self.recent_switches_unix_secs.len(),
                    self.policy.max_experiments_per_hour
                ),
                decided_at_unix_secs: now_unix_secs,
            };
        }

        let current_obs = observations
            .iter()
            .find(|o| o.profile_id == self.current_profile);
        let current_rate = current_obs.and_then(ProfileObservation::success_rate);

        // Pick best candidate with sufficient samples; break ties deterministically by RTT then profile_id.
        let mut best: Option<(&ProfileObservation, f64)> = None;
        for obs in observations {
            if obs.profile_id == self.current_profile {
                continue;
            }
            if obs.total_samples() < self.policy.min_samples {
                continue;
            }
            let Some(rate) = obs.success_rate() else {
                continue;
            };
            let is_better = match best {
                None => true,
                Some((prev_obs, prev_rate)) => {
                    if (rate - prev_rate).abs() > 1e-9 {
                        rate > prev_rate
                    } else {
                        match (obs.median_rtt_ms, prev_obs.median_rtt_ms) {
                            (Some(a), Some(b)) if a != b => a < b,
                            _ => obs.profile_id < prev_obs.profile_id,
                        }
                    }
                }
            };
            if is_better {
                best = Some((obs, rate));
            }
        }

        let Some((best_obs, best_rate)) = best else {
            return AdaptationDecision {
                action: AdaptationAction::KeepCurrent,
                reason: "insufficient candidate data (unknown/no-data); keeping stable profile"
                    .to_string(),
                decided_at_unix_secs: now_unix_secs,
            };
        };

        let baseline = current_rate.unwrap_or(0.0);
        let gain = best_rate - baseline;
        if gain < self.policy.hysteresis_margin {
            return AdaptationDecision {
                action: AdaptationAction::KeepCurrent,
                reason: format!(
                    "best candidate '{}' gain {:.3} is below hysteresis margin {:.3}",
                    best_obs.profile_id, gain, self.policy.hysteresis_margin
                ),
                decided_at_unix_secs: now_unix_secs,
            };
        }

        let target = best_obs.profile_id.clone();
        self.current_profile.clone_from(&target);
        self.last_switch_unix_secs = Some(now_unix_secs);
        self.recent_switches_unix_secs.push(now_unix_secs);

        AdaptationDecision {
            action: AdaptationAction::SwitchProfile { to: target },
            reason: format!(
                "candidate '{}' improved success rate from {:.2} to {:.2} (n={})",
                best_obs.profile_id,
                baseline,
                best_rate,
                best_obs.total_samples()
            ),
            decided_at_unix_secs: now_unix_secs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_stable_profile_on_unknown_or_insufficient_data() {
        let mut ctrl = AdaptiveController::new(AdaptivePolicy::default(), "general");
        let obs = vec![ProfileObservation {
            profile_id: "alt2".to_string(),
            successes: 2,
            failures: 0,
            median_rtt_ms: Some(20),
        }];
        let d = ctrl.evaluate(1000, &obs);
        assert_eq!(d.action, AdaptationAction::KeepCurrent);
        assert_eq!(ctrl.current_profile(), "general");
    }

    #[test]
    fn enforces_hysteresis_cooldown_budget_and_manual_override() {
        let policy = AdaptivePolicy {
            cooldown_secs: 60,
            hysteresis_margin: 0.20,
            min_samples: 5,
            max_experiments_per_hour: 2,
            manual_override: false,
        };
        let mut ctrl = AdaptiveController::new(policy, "p1");

        // Noisy small improvement (+0.10 < 0.20 hysteresis) -> no oscillation.
        let noisy = vec![
            ProfileObservation {
                profile_id: "p1".to_string(),
                successes: 8,
                failures: 2,
                median_rtt_ms: Some(40),
            },
            ProfileObservation {
                profile_id: "p2".to_string(),
                successes: 9,
                failures: 1,
                median_rtt_ms: Some(35),
            },
        ];
        assert_eq!(
            ctrl.evaluate(1000, &noisy).action,
            AdaptationAction::KeepCurrent
        );

        // Clear win (+0.50 >= 0.20) -> switches to p2.
        let clear_win = vec![
            ProfileObservation {
                profile_id: "p1".to_string(),
                successes: 4,
                failures: 6,
                median_rtt_ms: Some(90),
            },
            ProfileObservation {
                profile_id: "p2".to_string(),
                successes: 9,
                failures: 1,
                median_rtt_ms: Some(30),
            },
        ];
        assert_eq!(
            ctrl.evaluate(1000, &clear_win).action,
            AdaptationAction::SwitchProfile {
                to: "p2".to_string()
            }
        );

        // Immediate reverse attempt within cooldown (t=1030) -> blocked by cooldown.
        let reverse_win = vec![
            ProfileObservation {
                profile_id: "p2".to_string(),
                successes: 2,
                failures: 8,
                median_rtt_ms: Some(120),
            },
            ProfileObservation {
                profile_id: "p1".to_string(),
                successes: 10,
                failures: 0,
                median_rtt_ms: Some(20),
            },
        ];
        assert_eq!(
            ctrl.evaluate(1030, &reverse_win).action,
            AdaptationAction::KeepCurrent
        );

        // After cooldown (t=1100) -> 2nd switch allowed; 3rd switch (t=1200) blocked by hourly budget=2.
        assert_eq!(
            ctrl.evaluate(1100, &reverse_win).action,
            AdaptationAction::SwitchProfile {
                to: "p1".to_string()
            }
        );
        assert_eq!(
            ctrl.evaluate(1200, &clear_win).action,
            AdaptationAction::KeepCurrent
        );

        // Manual override always wins even after budget window resets.
        ctrl.set_manual_override(true);
        assert_eq!(
            ctrl.evaluate(9000, &clear_win).action,
            AdaptationAction::KeepCurrent
        );
    }
}
