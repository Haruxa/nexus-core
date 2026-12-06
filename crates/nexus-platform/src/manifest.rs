use std::path::Path;

use nexus_types::{BackendTrustStatus, NexusError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Single file expectation inside a pinned backend manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Relative path inside the backend root (forward slashes, no `..`).
    pub relative_path: String,
    /// Expected 64-character lowercase hex SHA256 digest.
    pub sha256: String,
}

/// Pinned manifest describing every trusted binary, driver, and script for a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedManifest {
    pub backend_version: String,
    pub entries: Vec<ManifestEntry>,
}

/// Result of verifying a backend directory on disk against a `VerifiedManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestVerificationReport {
    pub trust: BackendTrustStatus,
    pub manifest_sha256: String,
    pub missing_files: Vec<String>,
    pub tampered_files: Vec<String>,
}

impl VerifiedManifest {
    /// Computes the deterministic SHA256 digest of this manifest definition itself.
    pub fn manifest_sha256(&self) -> Result<String, NexusError> {
        let canonical = serde_json::to_vec(self)
            .map_err(|err| NexusError::Internal(format!("failed to serialize manifest: {err}")))?;
        Ok(hex_lower(&Sha256::digest(&canonical)))
    }

    /// Verifies every file listed in this manifest under `root_dir`.
    ///
    /// Rejects path traversal and symlink escapes outside `root_dir`.
    pub fn verify_dir(&self, root_dir: &Path) -> Result<ManifestVerificationReport, NexusError> {
        let manifest_sha256 = self.manifest_sha256()?;
        if self.entries.is_empty() {
            return Ok(ManifestVerificationReport {
                trust: BackendTrustStatus::Unverified,
                manifest_sha256,
                missing_files: Vec::new(),
                tampered_files: Vec::new(),
            });
        }

        let canonical_root = match std::fs::canonicalize(root_dir) {
            Ok(p) => p,
            Err(_) => {
                return Ok(ManifestVerificationReport {
                    trust: BackendTrustStatus::Missing,
                    manifest_sha256,
                    missing_files: self
                        .entries
                        .iter()
                        .map(|e| e.relative_path.clone())
                        .collect(),
                    tampered_files: Vec::new(),
                });
            }
        };

        let mut missing_files = Vec::new();
        let mut tampered_files = Vec::new();

        for entry in &self.entries {
            if !is_safe_relative_path(&entry.relative_path) {
                return Err(NexusError::validation(format!(
                    "manifest entry has unsafe path '{}'",
                    entry.relative_path
                )));
            }
            if !is_valid_sha256_hex(&entry.sha256) {
                return Err(NexusError::validation(format!(
                    "manifest entry '{}' has malformed SHA256",
                    entry.relative_path
                )));
            }

            let candidate = canonical_root.join(&entry.relative_path);
            let canonical_file = match std::fs::canonicalize(&candidate) {
                Ok(p) => p,
                Err(_) => {
                    missing_files.push(entry.relative_path.clone());
                    continue;
                }
            };

            if !canonical_file.starts_with(&canonical_root) {
                tampered_files.push(format!(
                    "{} (symlink/reparse escape outside root)",
                    entry.relative_path
                ));
                continue;
            }

            let actual = sha256_file(&canonical_file)?;
            if actual != entry.sha256 {
                tampered_files.push(entry.relative_path.clone());
            }
        }

        let trust = if !tampered_files.is_empty() {
            BackendTrustStatus::Tampered
        } else if !missing_files.is_empty() {
            BackendTrustStatus::Missing
        } else {
            BackendTrustStatus::Verified
        };

        Ok(ManifestVerificationReport {
            trust,
            manifest_sha256,
            missing_files,
            tampered_files,
        })
    }
}

/// Computes the lowercase hex SHA256 digest of a file on disk using streaming reads.
pub fn sha256_file(path: &Path) -> Result<String, NexusError> {
    use std::io::Read;

    let mut file = std::fs::File::open(path).map_err(|err| {
        NexusError::validation(format!(
            "cannot open '{}' for hashing: {err}",
            path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|err| {
            NexusError::validation(format!(
                "failed reading '{}' for hashing: {err}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn is_safe_relative_path(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.starts_with('\\')
        && rel.as_bytes().get(1) != Some(&b':')
        && !rel
            .split(['/', '\\'])
            .any(|seg| seg == ".." || seg.is_empty())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nexus-manifest-test-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("failed creating temp dir: {e}");
        }
        dir
    }

    #[test]
    fn verifies_matching_files_and_detects_single_byte_tamper() {
        let dir = temp_dir("tamper");
        let bin_dir = dir.join("bin");
        assert!(std::fs::create_dir_all(&bin_dir).is_ok());
        let target = bin_dir.join("sample.bin");
        assert!(std::fs::write(&target, b"trusted-payload").is_ok());

        let hash = match sha256_file(&target) {
            Ok(h) => h,
            Err(e) => panic!("hashing failed: {e}"),
        };

        let manifest = VerifiedManifest {
            backend_version: "v1.0.7".to_string(),
            entries: vec![ManifestEntry {
                relative_path: "bin/sample.bin".to_string(),
                sha256: hash,
            }],
        };

        let ok_report = match manifest.verify_dir(&dir) {
            Ok(r) => r,
            Err(e) => panic!("verify_dir failed: {e}"),
        };
        assert_eq!(ok_report.trust, BackendTrustStatus::Verified);
        assert!(ok_report.missing_files.is_empty());
        assert!(ok_report.tampered_files.is_empty());

        // Flip 1 byte -> must report Tampered.
        assert!(std::fs::write(&target, b"trusted-payloaD").is_ok());
        let tampered_report = match manifest.verify_dir(&dir) {
            Ok(r) => r,
            Err(e) => panic!("verify_dir failed: {e}"),
        };
        assert_eq!(tampered_report.trust, BackendTrustStatus::Tampered);
        assert_eq!(tampered_report.tampered_files, vec!["bin/sample.bin"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_traversal_in_manifest_entry() {
        let dir = temp_dir("traversal");
        let manifest = VerifiedManifest {
            backend_version: "v1.0.7".to_string(),
            entries: vec![ManifestEntry {
                relative_path: "../outside.bin".to_string(),
                sha256: "0".repeat(64),
            }],
        };
        assert!(manifest.verify_dir(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
