//! Cross-platform feasibility & capability profiles (`F19-01`, `F19-02`).
//!
//! References: `docs/platform/cross-platform-feasibility.md`, `ARCHITECTURE.md`.
//! Enforces strict honesty: never claims Windows WinDivert parity on Linux, OpenWrt, or Android.

use nexus_types::{MatchField, ReloadScope, RoutingMode};
use serde::{Deserialize, Serialize};

/// Target operating systems covered by Nexus Core's architecture & portability matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    WindowsX64,
    LinuxX86_64,
    OpenWrtLinux,
    AndroidVpnService,
}

/// Low-level packet interception / routing primitive available on each target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptionMechanism {
    WinDivertKernelDriver,
    LinuxNfqueueNftables,
    AndroidUserSpaceVpnService,
}

/// Honest platform capability profile used by control-plane checks and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCapabilityProfile {
    pub target: TargetPlatform,
    pub mechanism: InterceptionMechanism,
    pub supports_windivert: bool,
    pub requires_root_or_admin: bool,
    pub requires_vpn_service_tun_fd: bool,
    pub supported_match_fields: Vec<MatchField>,
    pub supported_routing_modes: Vec<RoutingMode>,
    pub default_reload_scope: ReloadScope,
    pub parity_notes: String,
}

impl PlatformCapabilityProfile {
    /// Returns the truthful capability profile for `target` (never fabricates parity).
    #[must_use]
    pub fn for_target(target: TargetPlatform) -> Self {
        match target {
            TargetPlatform::WindowsX64 => Self {
                target,
                mechanism: InterceptionMechanism::WinDivertKernelDriver,
                supports_windivert: true,
                requires_root_or_admin: true,
                requires_vpn_service_tun_fd: false,
                supported_match_fields: vec![
                    MatchField::Domain,
                    MatchField::IpCidr,
                    MatchField::Port,
                    MatchField::Protocol,
                ],
                supported_routing_modes: vec![
                    RoutingMode::Direct,
                    RoutingMode::PacketDesync,
                    RoutingMode::Proxy,
                ],
                default_reload_scope: ReloadScope::RestartRequired,
                parity_notes: "Primary Windows x64 target (WinDivert + Job Object isolation); per-app PID filtering is not supported by winws2.".to_string(),
            },
            TargetPlatform::LinuxX86_64 => Self {
                target,
                mechanism: InterceptionMechanism::LinuxNfqueueNftables,
                supports_windivert: false,
                requires_root_or_admin: true,
                requires_vpn_service_tun_fd: false,
                supported_match_fields: vec![
                    MatchField::Domain,
                    MatchField::IpCidr,
                    MatchField::Port,
                    MatchField::Protocol,
                ],
                supported_routing_modes: vec![
                    RoutingMode::Direct,
                    RoutingMode::PacketDesync,
                    RoutingMode::Proxy,
                ],
                default_reload_scope: ReloadScope::RestartRequired,
                parity_notes: "Linux x86_64 uses nfqws2 + nftables/NFQUEUE (CAP_NET_ADMIN); WinDivert is Windows-only.".to_string(),
            },
            TargetPlatform::OpenWrtLinux => Self {
                target,
                mechanism: InterceptionMechanism::LinuxNfqueueNftables,
                supports_windivert: false,
                requires_root_or_admin: true,
                requires_vpn_service_tun_fd: false,
                supported_match_fields: vec![
                    MatchField::Domain,
                    MatchField::IpCidr,
                    MatchField::Port,
                    MatchField::Protocol,
                ],
                supported_routing_modes: vec![RoutingMode::Direct, RoutingMode::PacketDesync],
                default_reload_scope: ReloadScope::RestartRequired,
                parity_notes: "OpenWrt router target requires headless nexusd/nexus-cli + musl/nftables; no desktop GUI or WinDivert.".to_string(),
            },
            TargetPlatform::AndroidVpnService => Self {
                target,
                mechanism: InterceptionMechanism::AndroidUserSpaceVpnService,
                supports_windivert: false,
                requires_root_or_admin: false,
                requires_vpn_service_tun_fd: true,
                supported_match_fields: vec![
                    MatchField::Domain,
                    MatchField::IpCidr,
                    MatchField::Port,
                    MatchField::Protocol,
                    MatchField::App,
                ],
                supported_routing_modes: vec![RoutingMode::Direct, RoutingMode::Proxy],
                default_reload_scope: ReloadScope::RestartRequired,
                parity_notes: "Android non-root VpnService operates on a single user-space TUN FD; no WinDivert or raw NFQUEUE desync parity.".to_string(),
            },
        }
    }
}

/// Detects the compiled host target platform at build time.
#[must_use]
pub const fn current_target_platform() -> TargetPlatform {
    #[cfg(target_os = "windows")]
    {
        TargetPlatform::WindowsX64
    }
    #[cfg(target_os = "android")]
    {
        TargetPlatform::AndroidVpnService
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
    {
        TargetPlatform::LinuxX86_64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_honest_cross_platform_capabilities_without_false_parity() {
        let win = PlatformCapabilityProfile::for_target(TargetPlatform::WindowsX64);
        assert!(win.supports_windivert);
        assert!(!win.supported_match_fields.contains(&MatchField::App));

        let linux = PlatformCapabilityProfile::for_target(TargetPlatform::LinuxX86_64);
        assert!(!linux.supports_windivert);
        assert_eq!(linux.mechanism, InterceptionMechanism::LinuxNfqueueNftables);

        let openwrt = PlatformCapabilityProfile::for_target(TargetPlatform::OpenWrtLinux);
        assert!(!openwrt.supports_windivert);
        assert!(!openwrt.requires_vpn_service_tun_fd);

        let android = PlatformCapabilityProfile::for_target(TargetPlatform::AndroidVpnService);
        assert!(!android.supports_windivert);
        assert!(!android.requires_root_or_admin);
        assert!(android.requires_vpn_service_tun_fd);
        assert!(
            !android
                .supported_routing_modes
                .contains(&RoutingMode::PacketDesync)
        );
        assert!(android.supported_match_fields.contains(&MatchField::App));
    }
}
