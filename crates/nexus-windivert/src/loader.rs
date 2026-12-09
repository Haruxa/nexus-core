//! SHA256-verified dynamic loader for `WinDivert.dll` v2.2.2 (`basil00/WinDivert`).

use std::path::{Path, PathBuf};

use nexus_engine::{CaptureSession, PacketTransport};
use nexus_types::{BackendTrustStatus, NexusError};
use sha2::{Digest, Sha256};

/// Pinned SHA256 of official unmodified `x64/WinDivert.dll` from `basil00/WinDivert v2.2.2` (`WinDivert-2.2.2-A.zip`).
pub const PINNED_WINDIVERT_OFFICIAL_DLL_SHA256: &str =
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";

/// Pinned SHA256 of `bin/WinDivert.dll` (ASLR-patched by `bol-van/zapret2 v1.0.7` CI).
pub const PINNED_WINDIVERT_DLL_SHA256: &str =
    "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0";

/// Pinned SHA256 of official signed `WinDivert64.sys` (Authenticode Valid, v2.2.2, `source-manifest.md`).
pub const PINNED_WINDIVERT_SYS_SHA256: &str =
    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";

/// Computes WinDivert 2.2 `WINDIVERT_ADDRESS` byte 10 flags for a modified/injected packet:
/// clears `Impostor` (`0x08`) so WinDivert does not decrement our exact IP TTL (matching
/// `bol-van/zapret2` `rawsend`), while setting `IPChecksum | TCPChecksum | UDPChecksum` (`0xE0`)
/// so Windows NIC checksum offload never overwrites our computed or intentionally corrupted checksums.
#[must_use]
pub const fn apply_modified_addr_flags(byte10: u8) -> u8 {
    (byte10 & !0x08) | 0x20 | 0x40 | 0x80
}

/// Returns `true` if `hex` matches a pinned verified `WinDivert.dll` v2.2.2 SHA256 digest.
#[must_use]
pub fn is_verified_windivert_dll_sha256(hex: &str) -> bool {
    hex == PINNED_WINDIVERT_OFFICIAL_DLL_SHA256 || hex == PINNED_WINDIVERT_DLL_SHA256
}

/// Resolves the directory containing `WinDivert.dll` and `WinDivert64.sys` inside `root`
/// (checks `root`, `root/bin`, and one nested archive folder `root/<subdir>/bin`).
#[must_use]
pub fn find_windivert_dir(root: &Path) -> Option<PathBuf> {
    let direct_candidates = [root.to_path_buf(), root.join("bin")];
    for cand in direct_candidates {
        if cand.join("WinDivert.dll").is_file() && cand.join("WinDivert64.sys").is_file() {
            return Some(cand);
        }
    }
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let nested_bin = path.join("bin");
                if nested_bin.join("WinDivert.dll").is_file()
                    && nested_bin.join("WinDivert64.sys").is_file()
                {
                    return Some(nested_bin);
                }
            }
        }
    }
    None
}

/// Verifies that `bin_dir` (or a nested Flowseal archive `bin/` inside it) contains
/// SHA256-matched `WinDivert.dll` and `WinDivert64.sys`.
pub fn verify_windivert_dir(bin_dir: &Path) -> Result<(PathBuf, PathBuf), NexusError> {
    let resolved_dir = find_windivert_dir(bin_dir).ok_or_else(|| {
        NexusError::BackendUnavailable(format!(
            "WinDivert.dll or WinDivert64.sys missing in {}",
            bin_dir.display()
        ))
    })?;
    let dll_path = resolved_dir.join("WinDivert.dll");
    let sys_path = resolved_dir.join("WinDivert64.sys");

    let dll_hash = sha256_file(&dll_path)?;
    if !is_verified_windivert_dll_sha256(&dll_hash) {
        return Err(NexusError::validation(format!(
            "WinDivert.dll SHA256 mismatch: got {dll_hash}"
        )));
    }

    let sys_hash = sha256_file(&sys_path)?;
    if sys_hash != PINNED_WINDIVERT_SYS_SHA256 {
        return Err(NexusError::validation(format!(
            "WinDivert64.sys SHA256 mismatch: expected {PINNED_WINDIVERT_SYS_SHA256}, got {sys_hash}"
        )));
    }

    Ok((dll_path, sys_path))
}

fn sha256_file(path: &Path) -> Result<String, NexusError> {
    let bytes = std::fs::read(path).map_err(|err| {
        NexusError::Internal(format!("failed to read '{}': {err}", path.display()))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Dynamic WinDivert 2.2 packet transport backed by SHA256-verified `WinDivert.dll` + `WinDivert64.sys`.
/// Searches `search_dirs` in priority order (independent `%LOCALAPPDATA%\NexusCore\windivert-2.2.2` first,
/// optional fallback directories second).
#[derive(Debug, Clone)]
pub struct WinDivertTransport {
    search_dirs: Vec<PathBuf>,
}

impl WinDivertTransport {
    #[must_use]
    pub fn new(primary_dir: PathBuf) -> Self {
        Self {
            search_dirs: vec![primary_dir],
        }
    }

    #[must_use]
    pub fn with_search_dirs(search_dirs: Vec<PathBuf>) -> Self {
        Self { search_dirs }
    }

    fn resolve_verified(&self) -> Result<(PathBuf, PathBuf), NexusError> {
        let mut last_err: Option<NexusError> = None;
        for dir in &self.search_dirs {
            match verify_windivert_dir(dir) {
                Ok(pair) => return Ok(pair),
                Err(err @ NexusError::Validation { .. }) => return Err(err),
                Err(err) => {
                    if last_err.is_none() {
                        last_err = Some(err);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            NexusError::BackendUnavailable(
                "WinDivert 2.2.2 driver is not downloaded yet".to_string(),
            )
        }))
    }
}

impl PacketTransport for WinDivertTransport {
    fn trust_status(&self) -> (BackendTrustStatus, bool, Option<String>) {
        match self.resolve_verified() {
            Ok(_) => (BackendTrustStatus::Verified, true, None),
            Err(NexusError::Validation { message, .. }) => {
                (BackendTrustStatus::Tampered, false, Some(message))
            }
            Err(err) => (BackendTrustStatus::Missing, false, Some(err.to_string())),
        }
    }

    fn open(&self, filter: &str) -> Result<Box<dyn CaptureSession>, NexusError> {
        let (dll_path, _sys_path) = self.resolve_verified()?;
        #[cfg(windows)]
        {
            win_impl::open_windivert(&dll_path, filter)
        }
        #[cfg(not(windows))]
        {
            let _ = (dll_path, filter);
            Err(NexusError::Unsupported(
                "WinDivert capture is only supported on Windows x64".to_string(),
            ))
        }
    }
}

#[cfg(windows)]
mod win_impl {
    use std::ffi::{CString, OsStr, c_char, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use nexus_engine::{CaptureSession, CapturedPacket, PacketAddress};
    use nexus_types::NexusError;
    use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const WINDIVERT_LAYER_NETWORK: u32 = 0;
    const WINDIVERT_SHUTDOWN_BOTH: u32 = 3;
    const WINDIVERT_ADDR_LEN: usize = 80; // WinDivert 2.2 WINDIVERT_ADDRESS size in bytes
    const MAX_PACKET_SIZE: usize = 65_535;
    const INVALID_HANDLE: isize = -1;

    type FnWinDivertOpen = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> isize;
    type FnWinDivertRecv = unsafe extern "C" fn(isize, *mut c_void, u32, *mut u32, *mut u8) -> i32;
    type FnWinDivertSend =
        unsafe extern "C" fn(isize, *const c_void, u32, *mut u32, *const u8) -> i32;
    type FnWinDivertShutdown = unsafe extern "C" fn(isize, u32) -> i32;
    type FnWinDivertClose = unsafe extern "C" fn(isize) -> i32;

    struct WinDivertApi {
        module: HMODULE,
        open: FnWinDivertOpen,
        recv: FnWinDivertRecv,
        send: FnWinDivertSend,
        shutdown: FnWinDivertShutdown,
        close: FnWinDivertClose,
    }

    // SAFETY: Loaded DLL function pointers and HMODULE are process-global and thread-safe to invoke.
    #[allow(unsafe_code)]
    unsafe impl Send for WinDivertApi {}
    #[allow(unsafe_code)]
    unsafe impl Sync for WinDivertApi {}

    impl Drop for WinDivertApi {
        fn drop(&mut self) {
            if !self.module.is_null() {
                // SAFETY: `self.module` was returned by `LoadLibraryW` and is owned exclusively by this `Arc`.
                #[allow(unsafe_code)]
                unsafe {
                    let _ = FreeLibrary(self.module);
                }
            }
        }
    }

    #[allow(unsafe_code)]
    fn load_api(dll_path: &Path) -> Result<Arc<WinDivertApi>, NexusError> {
        let wide: Vec<u16> = OsStr::new(dll_path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: `wide` is a valid NUL-terminated UTF-16 path to a SHA256-verified DLL.
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            let code = unsafe { GetLastError() };
            return Err(NexusError::BackendUnavailable(format!(
                "LoadLibraryW('{}') failed with Win32 error {code}",
                dll_path.display()
            )));
        }

        let load_sym = |name: &'static [u8]| -> Result<*const c_void, NexusError> {
            // SAFETY: `module` is valid and `name` is a static NUL-terminated ASCII symbol name.
            let ptr = unsafe { GetProcAddress(module, name.as_ptr()) };
            match ptr {
                Some(f) => Ok(f as *const c_void),
                None => Err(NexusError::BackendUnavailable(format!(
                    "missing WinDivert symbol '{}'",
                    String::from_utf8_lossy(name)
                ))),
            }
        };

        // SAFETY: Each symbol matches the documented WinDivert 2.2 C ABI (`windivert.h`).
        let api = unsafe {
            WinDivertApi {
                module,
                open: std::mem::transmute::<*const c_void, FnWinDivertOpen>(load_sym(
                    b"WinDivertOpen\0",
                )?),
                recv: std::mem::transmute::<*const c_void, FnWinDivertRecv>(load_sym(
                    b"WinDivertRecv\0",
                )?),
                send: std::mem::transmute::<*const c_void, FnWinDivertSend>(load_sym(
                    b"WinDivertSend\0",
                )?),
                shutdown: std::mem::transmute::<*const c_void, FnWinDivertShutdown>(load_sym(
                    b"WinDivertShutdown\0",
                )?),
                close: std::mem::transmute::<*const c_void, FnWinDivertClose>(load_sym(
                    b"WinDivertClose\0",
                )?),
            }
        };
        Ok(Arc::new(api))
    }

    struct SharedHandle {
        api: Arc<WinDivertApi>,
        handle: isize,
        closed: AtomicBool,
    }

    impl SharedHandle {
        fn trigger_shutdown(&self) {
            if !self.closed.load(Ordering::Acquire) && self.handle != INVALID_HANDLE {
                // SAFETY: `WinDivertShutdown` is explicitly documented as thread-safe to unblock `WinDivertRecv`.
                #[allow(unsafe_code)]
                unsafe {
                    let _ = (self.api.shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
                }
            }
        }

        fn close_once(&self) {
            if !self.closed.swap(true, Ordering::AcqRel) && self.handle != INVALID_HANDLE {
                // SAFETY: `close_once` ensures `WinDivertClose` is called at most once on a valid handle.
                #[allow(unsafe_code)]
                unsafe {
                    let _ = (self.api.shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
                    let _ = (self.api.close)(self.handle);
                }
            }
        }
    }

    impl Drop for SharedHandle {
        fn drop(&mut self) {
            self.close_once();
        }
    }

    struct WinDivertSession {
        shared: Arc<SharedHandle>,
        packet_buf: Vec<u8>,
    }

    impl CaptureSession for WinDivertSession {
        fn shutdown_handle(&self) -> Arc<dyn Fn() + Send + Sync> {
            let shared = Arc::clone(&self.shared);
            Arc::new(move || shared.trigger_shutdown())
        }

        fn recv(&mut self) -> Result<Option<CapturedPacket>, NexusError> {
            if self.shared.closed.load(Ordering::Acquire) {
                return Ok(None);
            }
            let mut recv_len: u32 = 0;
            let mut addr = vec![0u8; WINDIVERT_ADDR_LEN];

            // SAFETY: `packet_buf` has `MAX_PACKET_SIZE` writable bytes, `addr` has `WINDIVERT_ADDR_LEN`
            // writable bytes, and `handle` is an open WinDivert handle kept alive by `self.shared`.
            #[allow(unsafe_code)]
            let ok = unsafe {
                (self.shared.api.recv)(
                    self.shared.handle,
                    self.packet_buf.as_mut_ptr().cast::<c_void>(),
                    u32::try_from(self.packet_buf.len()).unwrap_or(65_535),
                    &mut recv_len,
                    addr.as_mut_ptr(),
                )
            };

            if ok == 0 {
                // SAFETY: `GetLastError` reads thread-local last error with no preconditions.
                #[allow(unsafe_code)]
                let code = unsafe { GetLastError() };
                // ERROR_NO_DATA (232) or ERROR_OPERATION_ABORTED (995) indicates clean shutdown.
                if code == 232 || code == 995 || self.shared.closed.load(Ordering::Acquire) {
                    return Ok(None);
                }
                return Err(NexusError::Internal(format!(
                    "WinDivertRecv failed with Win32 error {code}"
                )));
            }

            let len = usize::try_from(recv_len)
                .unwrap_or(0)
                .min(self.packet_buf.len());
            Ok(Some(CapturedPacket {
                bytes: self.packet_buf[..len].to_vec(),
                addr: PacketAddress { raw: addr },
            }))
        }

        fn send(
            &mut self,
            packet: &[u8],
            addr: &PacketAddress,
            modified: bool,
        ) -> Result<(), NexusError> {
            if self.shared.closed.load(Ordering::Acquire) || addr.raw.len() < WINDIVERT_ADDR_LEN {
                return Ok(());
            }
            let mut send_len: u32 = 0;
            let ok = if modified {
                let mut send_addr = addr.raw.clone();
                send_addr[10] = super::apply_modified_addr_flags(send_addr[10]);
                // SAFETY: `packet` and `send_addr` are valid readable buffers.
                #[allow(unsafe_code)]
                unsafe {
                    (self.shared.api.send)(
                        self.shared.handle,
                        packet.as_ptr().cast::<c_void>(),
                        u32::try_from(packet.len()).unwrap_or(0),
                        &mut send_len,
                        send_addr.as_ptr(),
                    )
                }
            } else {
                // Zero-allocation fast path for passthrough packets.
                // SAFETY: `packet` and `addr.raw` are valid readable buffers.
                #[allow(unsafe_code)]
                unsafe {
                    (self.shared.api.send)(
                        self.shared.handle,
                        packet.as_ptr().cast::<c_void>(),
                        u32::try_from(packet.len()).unwrap_or(0),
                        &mut send_len,
                        addr.raw.as_ptr(),
                    )
                }
            };
            if ok == 0 {
                // SAFETY: `GetLastError` reads thread-local last error with no preconditions.
                #[allow(unsafe_code)]
                let code = unsafe { GetLastError() };
                return Err(NexusError::Internal(format!(
                    "WinDivertSend failed with Win32 error {code} (len={}, modified={modified})",
                    packet.len()
                )));
            }
            Ok(())
        }

        fn shutdown(&self) {
            self.shared.close_once();
        }
    }

    pub fn open_windivert(
        dll_path: &Path,
        filter: &str,
    ) -> Result<Box<dyn CaptureSession>, NexusError> {
        let api = load_api(dll_path)?;
        let c_filter = CString::new(filter)
            .map_err(|_| NexusError::validation("WinDivert filter contains interior NUL byte"))?;

        // SAFETY: `c_filter` is a valid NUL-terminated C string; `WINDIVERT_LAYER_NETWORK` = 0.
        #[allow(unsafe_code)]
        let handle = unsafe { (api.open)(c_filter.as_ptr(), WINDIVERT_LAYER_NETWORK, 0, 0) };
        if handle == INVALID_HANDLE || handle == 0 {
            // SAFETY: `GetLastError` is always safe to call.
            #[allow(unsafe_code)]
            let code = unsafe { GetLastError() };
            let hint = if code == 5 {
                " (Administrator elevation required for WinDivert64.sys)"
            } else {
                ""
            };
            return Err(NexusError::BackendUnavailable(format!(
                "WinDivertOpen failed with Win32 error {code}{hint}"
            )));
        }

        let shared = Arc::new(SharedHandle {
            api,
            handle,
            closed: AtomicBool::new(false),
        });
        Ok(Box::new(WinDivertSession {
            shared,
            packet_buf: vec![0u8; MAX_PACKET_SIZE],
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_windivert_dir_rejects_missing_or_tampered_files() {
        let tmp = std::env::temp_dir().join(format!(
            "nexus-wd-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::create_dir_all(&tmp);
        assert!(verify_windivert_dir(&tmp).is_err());

        // Write tampered dummy files — must fail closed with Integrity error
        let _ = std::fs::write(tmp.join("WinDivert.dll"), b"tampered-dll");
        let _ = std::fs::write(tmp.join("WinDivert64.sys"), b"tampered-sys");
        let res = verify_windivert_dir(&tmp);
        assert!(matches!(res, Err(NexusError::Validation { .. })));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn modified_addr_flags_clears_impostor_and_sets_checksums_preserving_outbound_and_ipv6() {
        // Outbound IPv4 with Impostor accidentally set (0x02 | 0x08 = 0x0A)
        let v4 = apply_modified_addr_flags(0x02 | 0x08);
        assert_eq!(v4 & 0x08, 0, "Impostor bit must be cleared");
        assert_eq!(v4 & 0x02, 0x02, "Outbound bit must be preserved");
        assert_eq!(v4 & 0xE0, 0xE0, "IP/TCP/UDP checksum flags must be set");

        // Outbound IPv6 (0x02 | 0x10 = 0x12)
        let v6 = apply_modified_addr_flags(0x02 | 0x10);
        assert_eq!(v6, 0xF2);
    }
}
