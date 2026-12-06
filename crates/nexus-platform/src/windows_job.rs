//! Isolated Windows Job Object wrapper ensuring zero orphan child processes.
//!
//! Uses `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so that if `nexus-broker` terminates or crashes,
//! Windows immediately terminates all assigned backend child processes (e.g., `winws2.exe`).

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};

use nexus_types::NexusError;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

/// Owned Windows Job Object handle with `KILL_ON_JOB_CLOSE` enabled.
#[derive(Debug)]
pub struct WinJobObject {
    handle: HANDLE,
}

// SAFETY: A Win32 Job Object `HANDLE` is thread-safe for assignment/termination/closing across threads.
unsafe impl Send for WinJobObject {}
// SAFETY: Operations on `HANDLE` are synchronized by the Windows kernel.
unsafe impl Sync for WinJobObject {}

impl WinJobObject {
    /// Creates an anonymous Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub fn new_kill_on_close() -> Result<Self, NexusError> {
        // SAFETY: Null security attributes and null name create a default anonymous Job Object.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            // SAFETY: `GetLastError` reads thread-local Win32 error code.
            let err = unsafe { GetLastError() };
            return Err(NexusError::Internal(format!(
                "CreateJobObjectW failed with Win32 error {err}"
            )));
        }

        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C POD struct valid when zeroed.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let info_len = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .map_err(|_| NexusError::Internal("JobObject struct size overflow".to_string()))?;

        // SAFETY: `handle` is valid; `info` points to a properly sized limit structure.
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast::<c_void>(),
                info_len,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` and `CloseHandle` on our owned handle.
            let err = unsafe { GetLastError() };
            unsafe {
                CloseHandle(handle);
            }
            return Err(NexusError::Internal(format!(
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed with Win32 error {err}"
            )));
        }

        Ok(Self { handle })
    }

    /// Assigns an existing process by PID to this Job Object.
    pub fn assign_pid(&self, pid: u32) -> Result<(), NexusError> {
        // SAFETY: `OpenProcess` with minimal required rights for job assignment.
        let proc_handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if proc_handle.is_null() {
            let err = unsafe { GetLastError() };
            return Err(NexusError::Internal(format!(
                "OpenProcess(pid={pid}) failed with Win32 error {err}"
            )));
        }

        // SAFETY: Both `self.handle` and `proc_handle` are valid kernel handles.
        let assigned = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
        let err = if assigned == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        // SAFETY: Close temporary process handle regardless of assignment result.
        unsafe {
            CloseHandle(proc_handle);
        }

        if assigned == 0 {
            return Err(NexusError::Internal(format!(
                "AssignProcessToJobObject(pid={pid}) failed with Win32 error {err}"
            )));
        }
        Ok(())
    }

    /// Terminates all processes assigned to this Job Object immediately.
    pub fn terminate_all(&self, exit_code: u32) -> Result<(), NexusError> {
        // SAFETY: `self.handle` is an owned valid Job Object handle.
        let ok = unsafe { TerminateJobObject(self.handle, exit_code) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(NexusError::Internal(format!(
                "TerminateJobObject failed with Win32 error {err}"
            )));
        }
        Ok(())
    }
}

impl Drop for WinJobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Owned handle closed exactly once on Drop, triggering KILL_ON_JOB_CLOSE.
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_drops_kill_on_close_job_object() {
        let job = WinJobObject::new_kill_on_close();
        assert!(job.is_ok());
    }
}
