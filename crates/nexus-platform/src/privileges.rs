//! Isolated privilege inspection module.
//!
//! Only this module (and `windows_job`) may use audited Win32 FFI calls.

use serde::{Deserialize, Serialize};

/// Current process elevation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeStatus {
    Elevated,
    StandardUser,
    Unknown,
}

/// Checks whether the current process has administrative elevation on Windows.
#[must_use]
pub fn current_privilege_status() -> PrivilegeStatus {
    #[cfg(windows)]
    {
        windows_impl::check_elevation()
    }
    #[cfg(not(windows))]
    {
        PrivilegeStatus::Unknown
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_impl {
    use std::ffi::c_void;
    use std::mem::size_of;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::PrivilegeStatus;

    pub(super) fn check_elevation() -> PrivilegeStatus {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle; `token` is a valid out pointer.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 || token.is_null() {
            return PrivilegeStatus::Unknown;
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut return_len: u32 = 0;
        let expected_len = u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0);

        // SAFETY: `token` is a valid opened token handle; `elevation` points to a properly sized struct.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elevation).cast::<c_void>(),
                expected_len,
                &mut return_len,
            )
        };

        // SAFETY: `token` was successfully opened by `OpenProcessToken` and is closed exactly once.
        unsafe {
            CloseHandle(token);
        }

        if ok == 0 {
            PrivilegeStatus::Unknown
        } else if elevation.TokenIsElevated != 0 {
            PrivilegeStatus::Elevated
        } else {
            PrivilegeStatus::StandardUser
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privilege_check_returns_known_variant_on_windows() {
        let status = current_privilege_status();
        #[cfg(windows)]
        assert!(matches!(
            status,
            PrivilegeStatus::Elevated | PrivilegeStatus::StandardUser
        ));
        #[cfg(not(windows))]
        let _ = status;
    }
}
