//! Direct, Flowseal-independent downloader for official `basil00/WinDivert v2.2.2`
//! (`WinDivert-2.2.2-A.zip`) with strict fail-closed SHA256 verification.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nexus_types::NexusError;
use nexus_windivert::{
    PINNED_WINDIVERT_OFFICIAL_DLL_SHA256, PINNED_WINDIVERT_SYS_SHA256, verify_windivert_dir,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

/// Official upstream release archive URL (`basil00/WinDivert v2.2.2`).
pub const WINDIVERT_2_2_2_URL: &str =
    "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip";

/// Pinned SHA256 of `WinDivert-2.2.2-A.zip` (405,137 bytes, verified in `source-manifest.md`).
pub const WINDIVERT_2_2_2_ZIP_SHA256: &str =
    "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15";

const MAX_WINDIVERT_ZIP_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard cap

/// Independent default directory for the standalone WinDivert 2.2.2 driver.
#[must_use]
pub fn default_windivert_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local)
            .join("NexusCore")
            .join("windivert-2.2.2");
    }
    PathBuf::from("windivert-2.2.2")
}

/// Summary returned by `POST /v1/engine/sync-driver`.
#[derive(Debug, Clone, Serialize)]
pub struct WinDivertSyncResult {
    pub version: String,
    pub source_url: String,
    pub dir: String,
    pub dll_sha256: String,
    pub sys_sha256: String,
    pub already_installed: bool,
}

/// Downloads and SHA256-verifies official `basil00/WinDivert v2.2.2` directly into `dest_dir`
/// without touching Flowseal, Zapret2, or Cygwin.
pub async fn download_and_verify_windivert(
    dest_dir: &Path,
) -> Result<WinDivertSyncResult, NexusError> {
    if verify_windivert_dir(dest_dir).is_ok() {
        return Ok(WinDivertSyncResult {
            version: "2.2.2".to_string(),
            source_url: WINDIVERT_2_2_2_URL.to_string(),
            dir: dest_dir.display().to_string(),
            dll_sha256: PINNED_WINDIVERT_OFFICIAL_DLL_SHA256.to_string(),
            sys_sha256: PINNED_WINDIVERT_SYS_SHA256.to_string(),
            already_installed: true,
        });
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("NexusCore/0.1 (GPL-3.0; +https://github.com/Haruxa/nexus-core)")
        .build()
        .map_err(|err| NexusError::Internal(format!("HTTP client init failed: {err}")))?;

    let resp = client
        .get(WINDIVERT_2_2_2_URL)
        .send()
        .await
        .map_err(|err| {
            NexusError::BackendUnavailable(format!("failed to download WinDivert 2.2.2: {err}"))
        })?;
    if !resp.status().is_success() {
        return Err(NexusError::BackendUnavailable(format!(
            "WinDivert download returned HTTP {}",
            resp.status()
        )));
    }

    let bytes = resp.bytes().await.map_err(|err| {
        NexusError::BackendUnavailable(format!("failed reading WinDivert archive: {err}"))
    })?;
    if bytes.len() > MAX_WINDIVERT_ZIP_BYTES {
        return Err(NexusError::validation(
            "WinDivert archive exceeds 2 MiB safety limit",
        ));
    }

    let dest = dest_dir.to_path_buf();
    let archive_vec = bytes.to_vec();
    tokio::task::spawn_blocking(move || extract_verified_windivert_zip(&archive_vec, &dest))
        .await
        .map_err(|err| {
            NexusError::Internal(format!("WinDivert extraction task failed: {err}"))
        })??;

    Ok(WinDivertSyncResult {
        version: "2.2.2".to_string(),
        source_url: WINDIVERT_2_2_2_URL.to_string(),
        dir: dest_dir.display().to_string(),
        dll_sha256: PINNED_WINDIVERT_OFFICIAL_DLL_SHA256.to_string(),
        sys_sha256: PINNED_WINDIVERT_SYS_SHA256.to_string(),
        already_installed: false,
    })
}

/// Strictly verifies archive SHA256, extracts ONLY `x64/WinDivert.dll`, `x64/WinDivert64.sys`,
/// and `LICENSE`, then verifies extracted binary SHA256 digests fail-closed.
pub fn extract_verified_windivert_zip(zip_bytes: &[u8], dest_dir: &Path) -> Result<(), NexusError> {
    let actual_zip_sha = sha256_hex(zip_bytes);
    if actual_zip_sha != WINDIVERT_2_2_2_ZIP_SHA256 {
        return Err(NexusError::validation(format!(
            "WinDivert-2.2.2-A.zip SHA256 mismatch: expected {WINDIVERT_2_2_2_ZIP_SHA256}, got {actual_zip_sha}"
        )));
    }

    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|err| NexusError::validation(format!("corrupt WinDivert zip: {err}")))?;

    let mut dll_bytes: Option<Vec<u8>> = None;
    let mut sys_bytes: Option<Vec<u8>> = None;
    let mut license_bytes: Option<Vec<u8>> = None;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|err| NexusError::validation(format!("zip entry error: {err}")))?;
        let name = entry.name().replace('\\', "/");
        if name.contains("..") {
            continue;
        }
        if name.ends_with("/x64/WinDivert.dll") || name == "x64/WinDivert.dll" {
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|err| NexusError::Internal(format!("read WinDivert.dll failed: {err}")))?;
            dll_bytes = Some(buf);
        } else if name.ends_with("/x64/WinDivert64.sys") || name == "x64/WinDivert64.sys" {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).map_err(|err| {
                NexusError::Internal(format!("read WinDivert64.sys failed: {err}"))
            })?;
            sys_bytes = Some(buf);
        } else if name.ends_with("/LICENSE") || name == "LICENSE" {
            let mut buf = Vec::new();
            let _ = entry.read_to_end(&mut buf);
            license_bytes = Some(buf);
        }
    }

    let dll = dll_bytes.ok_or_else(|| {
        NexusError::validation("x64/WinDivert.dll not found inside WinDivert-2.2.2-A.zip")
    })?;
    let sys = sys_bytes.ok_or_else(|| {
        NexusError::validation("x64/WinDivert64.sys not found inside WinDivert-2.2.2-A.zip")
    })?;

    let dll_sha = sha256_hex(&dll);
    if dll_sha != PINNED_WINDIVERT_OFFICIAL_DLL_SHA256 {
        return Err(NexusError::validation(format!(
            "extracted WinDivert.dll SHA256 mismatch: got {dll_sha}"
        )));
    }
    let sys_sha = sha256_hex(&sys);
    if sys_sha != PINNED_WINDIVERT_SYS_SHA256 {
        return Err(NexusError::validation(format!(
            "extracted WinDivert64.sys SHA256 mismatch: got {sys_sha}"
        )));
    }

    std::fs::create_dir_all(dest_dir).map_err(|err| {
        NexusError::Internal(format!("failed to create '{}': {err}", dest_dir.display()))
    })?;
    std::fs::write(dest_dir.join("WinDivert.dll"), &dll)
        .map_err(|err| NexusError::Internal(format!("failed to write WinDivert.dll: {err}")))?;
    std::fs::write(dest_dir.join("WinDivert64.sys"), &sys)
        .map_err(|err| NexusError::Internal(format!("failed to write WinDivert64.sys: {err}")))?;
    if let Some(lic) = license_bytes {
        let _ = std::fs::write(dest_dir.join("LICENSE"), &lic);
    }

    let _ = verify_windivert_dir(dest_dir)?;
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_tampered_windivert_zip_fail_closed() {
        let tmp = std::env::temp_dir().join("nexus-wd-zip-bad-test");
        let res = extract_verified_windivert_zip(b"not-a-valid-windivert-zip", &tmp);
        assert!(matches!(res, Err(NexusError::Validation { .. })));
    }
}
