//! Deterministic Smart Adaptive Engine (`F02-01`) and Shadow Isolation runner (`F11-01`).
//!
//! No LLM or cloud dependency: pure deterministic statistics with cooldown, hysteresis,
//! confidence minimum, experiment budget, manual override, and fail-closed shadow isolation.

pub mod shadow;
pub mod simulator;

pub use shadow::{ShadowIsolationCapability, ShadowProbeBudget, ShadowProbeResult, ShadowRunner};
pub use simulator::{
    AdaptationAction, AdaptationDecision, AdaptiveController, AdaptivePolicy, ProfileObservation,
};
