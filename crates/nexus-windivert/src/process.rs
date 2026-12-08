//! Read-only Windows per-app process attribution (`PROCESS-NAME`) using IP Helper API
//! (`GetExtendedTcpTable` / `GetExtendedUdpTable`) + `QueryFullProcessImageNameW` with bounded caching.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nexus_engine::{ProcessResolver, TransportProto};

const SOCKET_TABLE_TTL: Duration = Duration::from_millis(250);
const PID_NAME_TTL: Duration = Duration::from_secs(5);
const MAX_PID_CACHE: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SocketKey {
    proto: TransportProto,
    local_port: u16,
}

#[derive(Debug)]
struct ProcessCache {
    last_table_refresh: Option<Instant>,
    socket_to_pid: HashMap<SocketKey, u32>,
    pid_to_name: HashMap<u32, (String, Instant)>,
}

impl Default for ProcessCache {
    fn default() -> Self {
        Self {
            last_table_refresh: None,
            socket_to_pid: HashMap::with_capacity(256),
            pid_to_name: HashMap::with_capacity(128),
        }
    }
}

/// Thread-safe, read-only Windows process resolver implementing `nexus_engine::ProcessResolver`.
#[derive(Debug, Default)]
pub struct WindowsProcessResolver {
    cache: Mutex<ProcessCache>,
}

impl WindowsProcessResolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl ProcessResolver for WindowsProcessResolver {
    fn resolve_process(
        &self,
        proto: TransportProto,
        _local_ip: IpAddr,
        local_port: u16,
    ) -> Option<String> {
        let now = Instant::now();
        let mut cache = self.cache.lock().ok()?;

        let need_refresh = cache
            .last_table_refresh
            .is_none_or(|ts| now.saturating_duration_since(ts) >= SOCKET_TABLE_TTL);
        if need_refresh {
            cache.socket_to_pid.clear();
            platform::populate_socket_table(&mut cache.socket_to_pid);
            cache.last_table_refresh = Some(now);
        }

        let pid = *cache.socket_to_pid.get(&SocketKey { proto, local_port })?;
        if let Some((name, ts)) = cache.pid_to_name.get(&pid)
            && now.saturating_duration_since(*ts) < PID_NAME_TTL
        {
            return Some(name.clone());
        }

        let resolved = platform::resolve_pid_basename(pid)?;
        if cache.pid_to_name.len() >= MAX_PID_CACHE {
            cache
                .pid_to_name
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < PID_NAME_TTL);
        }
        cache.pid_to_name.insert(pid, (resolved.clone(), now));
        Some(resolved)
    }
}

#[cfg(windows)]
mod platform {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::path::Path;

    use nexus_engine::TransportProto;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    use super::SocketKey;

    pub(super) fn populate_socket_table(out: &mut HashMap<SocketKey, u32>) {
        populate_tcp_v4(out);
        populate_tcp_v6(out);
        populate_udp_v4(out);
        populate_udp_v6(out);
    }

    #[allow(unsafe_code)]
    fn populate_tcp_v4(out: &mut HashMap<SocketKey, u32>) {
        let mut size: u32 = 0;
        // SAFETY: Sizing query with null buffer per MSDN `GetExtendedTcpTable` contract.
        let rc = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return;
        }
        let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
        // SAFETY: `buf` has `size` writable bytes matching the requested table size.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc != NO_ERROR || buf.len() < 4 {
            return;
        }
        let count =
            usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        for i in 0..count {
            let offset = 4 + i.saturating_mul(row_size);
            if offset + row_size > buf.len() {
                break;
            }
            // SAFETY: Bounds checked above; `read_unaligned` handles arbitrary byte alignment safely.
            let row = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<MIB_TCPROW_OWNER_PID>())
            };
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if port > 0 && row.dwOwningPid > 0 {
                out.insert(
                    SocketKey {
                        proto: TransportProto::Tcp,
                        local_port: port,
                    },
                    row.dwOwningPid,
                );
            }
        }
    }

    #[allow(unsafe_code)]
    fn populate_tcp_v6(out: &mut HashMap<SocketKey, u32>) {
        let mut size: u32 = 0;
        // SAFETY: Sizing query with null buffer.
        let rc = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                u32::from(AF_INET6),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return;
        }
        let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
        // SAFETY: `buf` has `size` writable bytes.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut size,
                0,
                u32::from(AF_INET6),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc != NO_ERROR || buf.len() < 4 {
            return;
        }
        let count =
            usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
        let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        for i in 0..count {
            let offset = 4 + i.saturating_mul(row_size);
            if offset + row_size > buf.len() {
                break;
            }
            // SAFETY: Bounds checked above; `read_unaligned` handles alignment safely.
            let row = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<MIB_TCP6ROW_OWNER_PID>())
            };
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if port > 0 && row.dwOwningPid > 0 {
                out.insert(
                    SocketKey {
                        proto: TransportProto::Tcp,
                        local_port: port,
                    },
                    row.dwOwningPid,
                );
            }
        }
    }

    #[allow(unsafe_code)]
    fn populate_udp_v4(out: &mut HashMap<SocketKey, u32>) {
        let mut size: u32 = 0;
        // SAFETY: Sizing query with null buffer.
        let rc = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                u32::from(AF_INET),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return;
        }
        let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
        // SAFETY: `buf` has `size` writable bytes.
        let rc = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut size,
                0,
                u32::from(AF_INET),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc != NO_ERROR || buf.len() < 4 {
            return;
        }
        let count =
            usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
        let row_size = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
        for i in 0..count {
            let offset = 4 + i.saturating_mul(row_size);
            if offset + row_size > buf.len() {
                break;
            }
            // SAFETY: Bounds checked above.
            let row = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<MIB_UDPROW_OWNER_PID>())
            };
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if port > 0 && row.dwOwningPid > 0 {
                out.insert(
                    SocketKey {
                        proto: TransportProto::Udp,
                        local_port: port,
                    },
                    row.dwOwningPid,
                );
            }
        }
    }

    #[allow(unsafe_code)]
    fn populate_udp_v6(out: &mut HashMap<SocketKey, u32>) {
        let mut size: u32 = 0;
        // SAFETY: Sizing query with null buffer.
        let rc = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                u32::from(AF_INET6),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return;
        }
        let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
        // SAFETY: `buf` has `size` writable bytes.
        let rc = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut size,
                0,
                u32::from(AF_INET6),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc != NO_ERROR || buf.len() < 4 {
            return;
        }
        let count =
            usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
        let row_size = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
        for i in 0..count {
            let offset = 4 + i.saturating_mul(row_size);
            if offset + row_size > buf.len() {
                break;
            }
            // SAFETY: Bounds checked above.
            let row = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<MIB_UDP6ROW_OWNER_PID>())
            };
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if port > 0 && row.dwOwningPid > 0 {
                out.insert(
                    SocketKey {
                        proto: TransportProto::Udp,
                        local_port: port,
                    },
                    row.dwOwningPid,
                );
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn resolve_pid_basename(pid: u32) -> Option<String> {
        // SAFETY: Opening process handle with minimal read-only `PROCESS_QUERY_LIMITED_INFORMATION`.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut wide = vec![0u16; 1024];
        let mut len = u32::try_from(wide.len()).unwrap_or(1024);
        // SAFETY: `wide` has `len` writable `u16` elements; `handle` is valid and closed right after.
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, wide.as_mut_ptr(), &mut len) };
        // SAFETY: `handle` is non-null and owned exclusively here.
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok == 0 || len == 0 {
            return None;
        }
        let path_str = String::from_utf16_lossy(&wide[..usize::try_from(len).unwrap_or(0)]);
        Path::new(&path_str)
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
    }
}

#[cfg(not(windows))]
mod platform {
    use super::SocketKey;
    use std::collections::HashMap;

    pub(super) fn populate_socket_table(_out: &mut HashMap<SocketKey, u32>) {}
    pub(super) fn resolve_pid_basename(_pid: u32) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;

    #[test]
    fn resolves_own_listening_socket_on_windows_without_elevation() {
        let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) else {
            panic!("failed to bind test loopback listener");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("failed to read local_addr");
        };
        let resolver = WindowsProcessResolver::new();
        let resolved = resolver.resolve_process(TransportProto::Tcp, addr.ip(), addr.port());
        #[cfg(windows)]
        {
            let Some(name) = resolved else {
                panic!("expected WindowsProcessResolver to identify our own test executable");
            };
            assert!(name.ends_with(".exe"), "unexpected process name: {name}");
        }
        #[cfg(not(windows))]
        {
            assert!(resolved.is_none());
        }
    }
}
