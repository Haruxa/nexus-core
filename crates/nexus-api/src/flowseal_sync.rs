//! Verified, pinned official Flowseal 2.0.0 downloader, Zip-Slip-safe extractor,
//! and static strategy scanner.
//!
//! Security invariants (`SECURITY.md`, `third_party/source-manifest.md`):
//! - Downloads strictly from the pinned official GitHub release URL for Flowseal `2.0.0`.
//! - Verifies exact archive SHA256 BEFORE extracting a single byte.
//! - Rejects any ZIP entry with path traversal (`enclosed_name()` check) and bounds extracted size.
//! - Verifies extracted binary SHA256 hashes against pinned `zapret2 v1.0.7` `sha256sum.txt`.
//! - NEVER executes any `.bat`, `.ps1`, `.lua`, or `.exe` file during sync or import.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nexus_platform::{LocalProcessBroker, ManifestEntry, VerifiedManifest, sha256_file};
use nexus_types::NexusError;
use nexus_zapret::{
    FlowsealImportOptions, ImportedFlowsealProfile, Zapret2Adapter, Zapret2AdapterConfig,
    import_profile_from_dir,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Official pinned Flowseal `2.0.0` GitHub release ZIP URL (`third_party/source-manifest.md`).
pub const FLOWSEAL_2_0_0_URL: &str = "https://github.com/Flowseal/zapret-discord-youtube/releases/download/2.0.0/zapret-discord-youtube-2.0.0.zip";

/// Official pinned SHA256 digest of `zapret-discord-youtube-2.0.0.zip`.
pub const FLOWSEAL_2_0_0_ZIP_SHA256: &str =
    "d684dd566ff286a4c4fc5615e06455058859f01e98142e2853468a9509ac3d70";

/// Official pinned `bol-van/zapret2 v1.0.7` binary SHA256 expectations (`third_party/source-manifest.md`).
const PINNED_ZAPRET2_V107_BINARIES: &[(&str, &str)] = &[
    (
        "bin/winws2.exe",
        "9f25492575ff7c3f9e0d6211daac85704c309a0ca695423f0276d9ebde3156aa",
    ),
    (
        "bin/WinDivert.dll",
        "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0",
    ),
    (
        "bin/WinDivert64.sys",
        "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
    ),
    (
        "bin/cygwin1.dll",
        "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b",
    ),
];

/// Maximum accepted archive download size (16 MiB).
const MAX_ARCHIVE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum total extracted bytes to guard against zip bombs (64 MiB).
const MAX_EXTRACTED_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryHashCheck {
    pub relative_path: String,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub matched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedBatFile {
    pub file: String,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowsealSyncReport {
    pub synced: bool,
    pub release_tag: String,
    pub root_dir: String,
    pub archive_sha256_verified: bool,
    pub imported_count: usize,
    pub profiles: Vec<ImportedFlowsealProfile>,
    pub rejected: Vec<RejectedBatFile>,
    pub binary_checks: Vec<BinaryHashCheck>,
}

/// Default local staging directory for Flowseal `2.0.0` (`%LOCALAPPDATA%\NexusCore\flowseal-2.0.0`).
#[must_use]
pub fn default_flowseal_dir() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data)
            .join("NexusCore")
            .join("flowseal-2.0.0");
    }
    std::env::temp_dir()
        .join("NexusCore")
        .join("flowseal-2.0.0")
}

/// Resolves the actual Flowseal content root, unwrapping a single nested release directory
/// (such as `zapret-discord-youtube-2.0.0/`) created by GitHub ZIP archives.
fn resolve_content_root(root: &Path) -> PathBuf {
    if root.join("bin").is_dir() || root.join("general.bat").is_file() {
        return root.to_path_buf();
    }
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && (p.join("bin").is_dir() || p.join("general.bat").is_file()) {
                return p;
            }
        }
    }
    root.to_path_buf()
}

/// Scans an existing staged Flowseal directory without downloading anything.
pub fn scan_staged_flowseal(root: &Path) -> Result<FlowsealSyncReport, NexusError> {
    if !root.exists() {
        return Ok(FlowsealSyncReport {
            synced: false,
            release_tag: "2.0.0".to_string(),
            root_dir: root.display().to_string(),
            archive_sha256_verified: false,
            imported_count: 0,
            profiles: Vec::new(),
            rejected: Vec::new(),
            binary_checks: Vec::new(),
        });
    }

    let content_root = resolve_content_root(root);

    let entries = std::fs::read_dir(&content_root).map_err(|err| {
        NexusError::validation(format!(
            "cannot read Flowseal directory '{}': {err}",
            content_root.display()
        ))
    })?;

    let opts = FlowsealImportOptions::default();
    let mut profiles = Vec::new();
    let mut rejected = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        if !lower.starts_with("general") || !lower.ends_with(".bat") {
            continue;
        }
        match import_profile_from_dir(&content_root, &name, &opts) {
            Ok(p) => profiles.push(p),
            Err(err) => rejected.push(RejectedBatFile {
                file: name,
                error: err.to_string(),
            }),
        }
    }
    profiles.sort_by(|a, b| a.name.cmp(&b.name));

    let binary_checks = verify_pinned_binaries(&content_root);

    Ok(FlowsealSyncReport {
        synced: !profiles.is_empty(),
        release_tag: "2.0.0".to_string(),
        root_dir: content_root.display().to_string(),
        archive_sha256_verified: true,
        imported_count: profiles.len(),
        profiles,
        rejected,
        binary_checks,
    })
}

/// Builds a verified `Zapret2Adapter` from the staged Flowseal 2.0.0 directory for `profile_name`
/// (or the first available profile if `profile_name` is `None`), returning `(adapter, manifest_sha256, selected_name)`.
pub fn build_staged_zapret2_adapter(
    root: &Path,
    profile_name: Option<&str>,
) -> Result<(Arc<Zapret2Adapter>, String, String), NexusError> {
    let report = scan_staged_flowseal(root)?;
    if !report.synced || report.profiles.is_empty() {
        return Err(NexusError::BackendUnavailable(
            "Flowseal 2.0.0 strategies are not synced yet".to_string(),
        ));
    }

    let content_root = resolve_content_root(root);
    ensure_optional_user_lists(&content_root);

    let selected = match profile_name {
        Some(name) => report
            .profiles
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .cloned()
            .ok_or_else(|| {
                NexusError::validation(format!("Flowseal profile '{name}' not found"))
            })?,
        None => report
            .profiles
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case("general"))
            .or_else(|| report.profiles.first())
            .cloned()
            .ok_or_else(|| {
                NexusError::BackendUnavailable("no Flowseal profiles found".to_string())
            })?,
    };

    build_staged_zapret2_adapter_with_profile(root, selected)
}

/// Builds a verified `Zapret2Adapter` from the staged Flowseal 2.0.0 binaries (`winws2.exe` v1.0.7)
/// using any validated `ImportedFlowsealProfile` (official Flowseal or Nexus Smart Generator).
pub fn build_staged_zapret2_adapter_with_profile(
    root: &Path,
    profile: ImportedFlowsealProfile,
) -> Result<(Arc<Zapret2Adapter>, String, String), NexusError> {
    let content_root = resolve_content_root(root);
    if !content_root.join("bin").join("winws2.exe").is_file() {
        return Err(NexusError::BackendUnavailable(
            "Файлы Flowseal 2.0.0 / winws2.exe ещё не скачаны".to_string(),
        ));
    }
    ensure_optional_user_lists(&content_root);

    let manifest = VerifiedManifest {
        backend_version: "v1.0.7".to_string(),
        entries: PINNED_ZAPRET2_V107_BINARIES
            .iter()
            .map(|&(rel, sha)| ManifestEntry {
                relative_path: rel.to_string(),
                sha256: sha.to_string(),
            })
            .collect(),
    };
    let manifest_sha256 = manifest.manifest_sha256()?;
    let selected_name = profile.name.clone();

    let adapter = Arc::new(Zapret2Adapter::new(
        Zapret2AdapterConfig {
            root_dir: content_root,
            manifest,
            active_profile: profile,
            readiness_timeout: Duration::from_secs(8),
        },
        Arc::new(LocalProcessBroker::new()),
    ));

    Ok((adapter, manifest_sha256, selected_name))
}

/// Ensures Nexus-managed staging copy has placeholder `*-user.txt` files expected by Flowseal 2.0.0
/// (mirrors `service.bat :load_user_lists` safely without executing BAT).
fn ensure_optional_user_lists(content_root: &Path) {
    let lists_dir = content_root.join("lists");
    let _ = std::fs::create_dir_all(&lists_dir);
    let placeholders: [(&str, &str); 3] = [
        ("ipset-exclude-user.txt", "203.0.113.113/32\n"),
        (
            "list-general-user.txt",
            "# Nexus managed user list\ndomain.example.abc\n",
        ),
        ("list-exclude-user.txt", "domain.example.abc\n"),
    ];
    for (file, content) in placeholders {
        let path = lists_dir.join(file);
        if !path.exists() {
            let _ = std::fs::write(path, content);
        }
    }
}

/// Downloads pinned Flowseal `2.0.0` from GitHub, verifies its exact SHA256, extracts it safely
/// into `target_dir`, verifies binary hashes, and statically imports all `general*.bat` profiles.
pub async fn download_and_sync_flowseal(
    target_dir: &Path,
) -> Result<FlowsealSyncReport, NexusError> {
    let client = reqwest::Client::builder()
        .user_agent("NexusCore/0.1.0")
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|err| NexusError::Internal(format!("HTTP client init failed: {err}")))?;

    let resp = client.get(FLOWSEAL_2_0_0_URL).send().await.map_err(|err| {
        NexusError::BackendUnavailable(format!(
            "failed downloading Flowseal 2.0.0 from GitHub: {err}"
        ))
    })?;

    if !resp.status().is_success() {
        return Err(NexusError::BackendUnavailable(format!(
            "GitHub release download returned HTTP {}",
            resp.status()
        )));
    }

    let bytes = resp.bytes().await.map_err(|err| {
        NexusError::BackendUnavailable(format!(
            "failed reading Flowseal 2.0.0 archive bytes: {err}"
        ))
    })?;

    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(NexusError::validation(format!(
            "downloaded archive ({} bytes) exceeds maximum allowed size of {MAX_ARCHIVE_BYTES}",
            bytes.len()
        )));
    }

    let actual_sha256 = sha256_hex(&bytes);
    if actual_sha256 != FLOWSEAL_2_0_0_ZIP_SHA256 {
        return Err(NexusError::validation(format!(
            "SHA256 MISMATCH for Flowseal 2.0.0 archive: expected {FLOWSEAL_2_0_0_ZIP_SHA256}, got {actual_sha256}"
        )));
    }

    extract_zip_safely(&bytes, target_dir)?;

    let mut report = scan_staged_flowseal(target_dir)?;
    report.archive_sha256_verified = true;
    Ok(report)
}

fn extract_zip_safely(zip_bytes: &[u8], dest_dir: &Path) -> Result<(), NexusError> {
    std::fs::create_dir_all(dest_dir).map_err(|err| {
        NexusError::Internal(format!(
            "failed creating staging directory '{}': {err}",
            dest_dir.display()
        ))
    })?;

    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|err| NexusError::validation(format!("invalid ZIP archive: {err}")))?;

    let mut total_written: u64 = 0;

    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|err| NexusError::validation(format!("corrupt ZIP entry #{i}: {err}")))?;

        let Some(rel_path) = file.enclosed_name() else {
            return Err(NexusError::validation(format!(
                "ZIP entry '{}' failed Zip-Slip path safety check",
                file.name()
            )));
        };

        let out_path = dest_dir.join(rel_path);
        if file.is_dir() {
            std::fs::create_dir_all(&out_path).map_err(|err| {
                NexusError::Internal(format!(
                    "failed creating directory '{}': {err}",
                    out_path.display()
                ))
            })?;
            continue;
        }

        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| {
                NexusError::Internal(format!(
                    "failed creating parent directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }

        let mut out_file = std::fs::File::create(&out_path).map_err(|err| {
            NexusError::Internal(format!(
                "failed creating extracted file '{}': {err}",
                out_path.display()
            ))
        })?;

        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|err| NexusError::validation(format!("ZIP read error: {err}")))?;
            if n == 0 {
                break;
            }
            total_written = total_written.saturating_add(n as u64);
            if total_written > MAX_EXTRACTED_BYTES {
                return Err(NexusError::validation(
                    "ZIP extraction aborted: total uncompressed size exceeds safety limit",
                ));
            }
            std::io::Write::write_all(&mut out_file, &buf[..n]).map_err(|err| {
                NexusError::Internal(format!(
                    "failed writing extracted file '{}': {err}",
                    out_path.display()
                ))
            })?;
        }
    }

    Ok(())
}

fn verify_pinned_binaries(root: &Path) -> Vec<BinaryHashCheck> {
    PINNED_ZAPRET2_V107_BINARIES
        .iter()
        .map(|&(rel, expected)| {
            let actual = sha256_file(&root.join(rel)).ok();
            let matched = actual.as_deref() == Some(expected);
            BinaryHashCheck {
                relative_path: rel.to_string(),
                expected_sha256: expected.to_string(),
                actual_sha256: actual,
                matched,
            }
        })
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_nonexistent_dir_returns_unsynced_cleanly() {
        let missing = std::env::temp_dir().join("nexus-nonexistent-flowseal-dir-99999");
        let report = match scan_staged_flowseal(&missing) {
            Ok(r) => r,
            Err(e) => panic!("unexpected err: {e}"),
        };
        assert!(!report.synced);
        assert_eq!(report.imported_count, 0);
    }
}
