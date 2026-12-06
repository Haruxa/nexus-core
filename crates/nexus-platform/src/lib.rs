//! Platform abstraction layer: manifest SHA256 verification, privilege checks,
//! Windows Job Object orphan prevention, and allowlisted process broker.

pub mod broker;
pub mod manifest;
pub mod privileges;
pub mod targets;
#[cfg(windows)]
pub mod windows_job;

pub use broker::{
    BrokerProcessState, DEFAULT_WINDOWS_PIPE, LaunchSpec, LocalProcessBroker, ProcessBroker,
};
pub use manifest::{ManifestEntry, ManifestVerificationReport, VerifiedManifest, sha256_file};
pub use privileges::{PrivilegeStatus, current_privilege_status};
pub use targets::{
    InterceptionMechanism, PlatformCapabilityProfile, TargetPlatform, current_target_platform,
};
