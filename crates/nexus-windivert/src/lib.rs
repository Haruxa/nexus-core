//! Isolated OS FFI crate for Nexus. Native Engine (`WinDivert 2.2` dynamic loader + Windows
//! read-only per-app process table attribution).
//!
//! Security boundary:
//! - Crate-level `#![deny(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]`.
//! - Every `#[allow(unsafe_code)]` block is strictly documented with a `// SAFETY:` proof.
//! - `WinDivert.dll` is NEVER loaded unless both `WinDivert.dll` and `WinDivert64.sys` match their
//!   pinned SHA256 digests from `third_party/source-manifest.md`.

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(missing_debug_implementations)]

pub mod loader;
pub mod process;

pub use loader::{
    PINNED_WINDIVERT_DLL_SHA256, PINNED_WINDIVERT_OFFICIAL_DLL_SHA256, PINNED_WINDIVERT_SYS_SHA256,
    WinDivertTransport, find_windivert_dir, is_verified_windivert_dll_sha256, verify_windivert_dir,
};
pub use process::WindowsProcessResolver;
