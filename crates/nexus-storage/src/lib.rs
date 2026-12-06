//! Local SQLite storage for Nexus Core: transactional migrations, immutable config revisions,
//! snapshots with SHA256 integrity verification, and bounded retention.
//!
//! Security & privacy invariants (`ARCHITECTURE.md`, `SECURITY.md`):
//! - Never stores raw packet payloads, full URLs, DNS history, or credentials.
//! - Single controlled writer, WAL journal mode, foreign keys enabled, atomic transactions.

use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_config::{ConfigSnapshot, NexusConfig};
use nexus_types::{ConfigRevision, NexusError};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Current SQLite schema migration version.
pub const LATEST_DB_SCHEMA_VERSION: u32 = 2;

/// Maximum number of retained snapshots before oldest non-active snapshots are pruned.
pub const DEFAULT_MAX_SNAPSHOTS: usize = 50;

/// Integrity status of a stored snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotIntegrity {
    Valid,
    Corrupted,
}

/// Local-only aggregated network memory record (`F03-01`).
///
/// Privacy invariant: `network_alias` is an opaque local pseudonym; never transmitted off-device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkProfileMemory {
    pub network_alias: String,
    pub profile_name: String,
    pub backend_id: String,
    pub config_revision: ConfigRevision,
    pub success_count: u64,
    pub failure_count: u64,
    pub median_rtt_ms: Option<u32>,
    pub updated_at_unix_ms: i64,
    pub expires_at_unix_ms: i64,
}

/// Summary metadata for a stored snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub id: i64,
    pub revision: ConfigRevision,
    pub sha256: String,
    pub created_at_unix_ms: i64,
    pub note: String,
    pub integrity: SnapshotIntegrity,
}

/// Thread-safe single-writer SQLite storage handle.
pub struct NexusStorage {
    conn: Mutex<Connection>,
    max_snapshots: usize,
}

impl std::fmt::Debug for NexusStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NexusStorage")
            .field("max_snapshots", &self.max_snapshots)
            .finish_non_exhaustive()
    }
}

impl NexusStorage {
    /// Opens (or creates) a SQLite database at `path` and runs transactional migrations.
    pub fn open(path: &Path) -> Result<Self, NexusError> {
        let conn = Connection::open(path).map_err(|err| {
            NexusError::Internal(format!(
                "failed to open SQLite database '{}': {err}",
                path.display()
            ))
        })?;
        Self::init_connection(conn, DEFAULT_MAX_SNAPSHOTS)
    }

    /// Opens an in-memory SQLite database (useful for tests and ephemeral dry-runs).
    pub fn open_in_memory() -> Result<Self, NexusError> {
        let conn = Connection::open_in_memory().map_err(|err| {
            NexusError::Internal(format!("failed to open in-memory SQLite database: {err}"))
        })?;
        Self::init_connection(conn, DEFAULT_MAX_SNAPSHOTS)
    }

    fn init_connection(conn: Connection, max_snapshots: usize) -> Result<Self, NexusError> {
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|err| NexusError::Internal(format!("failed enabling SQLite WAL: {err}")))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|err| NexusError::Internal(format!("failed enabling foreign_keys: {err}")))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|err| {
                NexusError::Internal(format!("failed setting synchronous=FULL: {err}"))
            })?;

        let storage = Self {
            conn: Mutex::new(conn),
            max_snapshots: max_snapshots.max(1),
        };
        storage.migrate()?;
        Ok(storage)
    }

    fn migrate(&self) -> Result<(), NexusError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(db_err)?;

        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at_unix_ms INTEGER NOT NULL
            );",
        )
        .map_err(db_err)?;

        let current: u32 = tx
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(db_err)?;

        if current < 1 {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS config_revisions (
                    revision INTEGER PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    created_at_unix_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    revision INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    note TEXT NOT NULL,
                    created_at_unix_ms INTEGER NOT NULL,
                    FOREIGN KEY(revision) REFERENCES config_revisions(revision)
                );
                CREATE TABLE IF NOT EXISTS backend_manifests (
                    backend_id TEXT PRIMARY KEY,
                    version TEXT NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    verified_at_unix_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS operations (
                    operation_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at_unix_ms INTEGER NOT NULL
                );",
            )
            .map_err(db_err)?;

            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_unix_ms) VALUES (?1, ?2)",
                params![1u32, now_unix_ms()],
            )
            .map_err(db_err)?;
        }

        if current < 2 {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS network_profiles (
                    network_alias TEXT NOT NULL,
                    profile_name TEXT NOT NULL,
                    backend_id TEXT NOT NULL,
                    config_revision INTEGER NOT NULL,
                    success_count INTEGER NOT NULL DEFAULT 0,
                    failure_count INTEGER NOT NULL DEFAULT 0,
                    median_rtt_ms INTEGER,
                    updated_at_unix_ms INTEGER NOT NULL,
                    expires_at_unix_ms INTEGER NOT NULL,
                    PRIMARY KEY (network_alias, profile_name)
                );
                CREATE INDEX IF NOT EXISTS idx_network_profiles_expires
                    ON network_profiles(expires_at_unix_ms);",
            )
            .map_err(db_err)?;

            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_unix_ms) VALUES (?1, ?2)",
                params![2u32, now_unix_ms()],
            )
            .map_err(db_err)?;
        }

        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Returns the highest applied migration version.
    pub fn schema_version(&self) -> Result<u32, NexusError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .map_err(db_err)
    }

    /// Atomically persists a validated `ConfigSnapshot` as the next revision + snapshot,
    /// enforcing optimistic concurrency via `expected_revision`.
    pub fn commit_revision(
        &self,
        expected_revision: Option<ConfigRevision>,
        config: NexusConfig,
        note: &str,
    ) -> Result<ConfigSnapshot, NexusError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(db_err)?;

        let current_rev: Option<ConfigRevision> = tx
            .query_row("SELECT MAX(revision) FROM config_revisions", [], |row| {
                row.get::<_, Option<u64>>(0)
            })
            .map_err(db_err)?;

        if current_rev != expected_revision {
            return Err(NexusError::Conflict(format!(
                "revision conflict: expected {expected_revision:?}, active is {current_rev:?}"
            )));
        }

        let next_rev = current_rev.map_or(1, |r| r + 1);
        let snapshot = ConfigSnapshot::try_new(next_rev, config)?;
        let config_json = serde_json::to_string(&snapshot.config).map_err(|err| {
            NexusError::Internal(format!("failed to serialize config snapshot: {err}"))
        })?;
        let now = now_unix_ms();

        tx.execute(
            "INSERT INTO config_revisions (revision, sha256, config_json, created_at_unix_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![next_rev, snapshot.sha256, config_json, now],
        )
        .map_err(db_err)?;

        tx.execute(
            "INSERT INTO snapshots (revision, sha256, config_json, note, created_at_unix_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![next_rev, snapshot.sha256, config_json, note, now],
        )
        .map_err(db_err)?;

        // Enforce bounded snapshot retention.
        let max_keep = i64::try_from(self.max_snapshots).unwrap_or(50);
        tx.execute(
            "DELETE FROM snapshots WHERE id NOT IN (
                SELECT id FROM snapshots ORDER BY id DESC LIMIT ?1
            )",
            params![max_keep],
        )
        .map_err(db_err)?;

        tx.commit().map_err(db_err)?;
        Ok(snapshot)
    }

    /// Loads the latest committed `ConfigSnapshot` and verifies its SHA256 integrity.
    pub fn latest_revision(&self) -> Result<Option<ConfigSnapshot>, NexusError> {
        let conn = self.lock_conn()?;
        let row: Option<(u64, String, String)> = conn
            .query_row(
                "SELECT revision, sha256, config_json
                 FROM config_revisions
                 ORDER BY revision DESC
                 LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(db_err)?;

        let Some((revision, stored_sha, config_json)) = row else {
            return Ok(None);
        };
        let snap = verify_and_decode_snapshot(revision, &stored_sha, &config_json)?;
        Ok(Some(snap))
    }

    /// Lists stored snapshots with live SHA256 integrity status.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotSummary>, NexusError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, revision, sha256, config_json, note, created_at_unix_ms
                 FROM snapshots
                 ORDER BY id DESC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })
            .map_err(db_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (id, revision, stored_sha, config_json, note, created_at_unix_ms) =
                row.map_err(db_err)?;
            let integrity =
                if verify_and_decode_snapshot(revision, &stored_sha, &config_json).is_ok() {
                    SnapshotIntegrity::Valid
                } else {
                    SnapshotIntegrity::Corrupted
                };
            out.push(SnapshotSummary {
                id,
                revision,
                sha256: stored_sha,
                created_at_unix_ms,
                note,
                integrity,
            });
        }
        Ok(out)
    }

    /// Loads and integrity-checks a specific snapshot by ID for staged restore.
    pub fn load_snapshot(&self, snapshot_id: i64) -> Result<ConfigSnapshot, NexusError> {
        let conn = self.lock_conn()?;
        let row: Option<(u64, String, String)> = conn
            .query_row(
                "SELECT revision, sha256, config_json FROM snapshots WHERE id = ?1",
                params![snapshot_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(db_err)?;

        let Some((revision, stored_sha, config_json)) = row else {
            return Err(NexusError::validation(format!(
                "snapshot {snapshot_id} not found"
            )));
        };
        verify_and_decode_snapshot(revision, &stored_sha, &config_json)
    }

    /// Upserts a local-only network memory record with explicit TTL (`F03-01`).
    pub fn upsert_network_memory(&self, rec: &NetworkProfileMemory) -> Result<(), NexusError> {
        if rec.network_alias.trim().is_empty() || rec.profile_name.trim().is_empty() {
            return Err(NexusError::validation(
                "network_alias and profile_name must not be empty",
            ));
        }
        if rec.expires_at_unix_ms <= rec.updated_at_unix_ms {
            return Err(NexusError::validation(
                "network memory expires_at_unix_ms must be greater than updated_at_unix_ms",
            ));
        }
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO network_profiles (
                network_alias, profile_name, backend_id, config_revision,
                success_count, failure_count, median_rtt_ms,
                updated_at_unix_ms, expires_at_unix_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ON CONFLICT(network_alias, profile_name) DO UPDATE SET
                backend_id = excluded.backend_id,
                config_revision = excluded.config_revision,
                success_count = excluded.success_count,
                failure_count = excluded.failure_count,
                median_rtt_ms = excluded.median_rtt_ms,
                updated_at_unix_ms = excluded.updated_at_unix_ms,
                expires_at_unix_ms = excluded.expires_at_unix_ms",
            params![
                rec.network_alias,
                rec.profile_name,
                rec.backend_id,
                rec.config_revision,
                rec.success_count,
                rec.failure_count,
                rec.median_rtt_ms,
                rec.updated_at_unix_ms,
                rec.expires_at_unix_ms,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Lists non-expired memory records isolated strictly to `network_alias` at `now_ms`.
    /// Returns an empty vector for unknown networks (no fabricated defaults).
    pub fn list_network_memory(
        &self,
        network_alias: &str,
        now_ms: i64,
    ) -> Result<Vec<NetworkProfileMemory>, NexusError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT network_alias, profile_name, backend_id, config_revision,
                        success_count, failure_count, median_rtt_ms,
                        updated_at_unix_ms, expires_at_unix_ms
                 FROM network_profiles
                 WHERE network_alias = ?1 AND expires_at_unix_ms > ?2
                 ORDER BY profile_name ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![network_alias, now_ms], |r| {
                Ok(NetworkProfileMemory {
                    network_alias: r.get(0)?,
                    profile_name: r.get(1)?,
                    backend_id: r.get(2)?,
                    config_revision: r.get(3)?,
                    success_count: r.get(4)?,
                    failure_count: r.get(5)?,
                    median_rtt_ms: r.get(6)?,
                    updated_at_unix_ms: r.get(7)?,
                    expires_at_unix_ms: r.get(8)?,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    /// Lists all non-expired network memory records across all local aliases at `now_ms`.
    pub fn list_all_network_memory(
        &self,
        now_ms: i64,
    ) -> Result<Vec<NetworkProfileMemory>, NexusError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT network_alias, profile_name, backend_id, config_revision,
                        success_count, failure_count, median_rtt_ms,
                        updated_at_unix_ms, expires_at_unix_ms
                 FROM network_profiles
                 WHERE expires_at_unix_ms > ?1
                 ORDER BY updated_at_unix_ms DESC, profile_name ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![now_ms], |r| {
                Ok(NetworkProfileMemory {
                    network_alias: r.get(0)?,
                    profile_name: r.get(1)?,
                    backend_id: r.get(2)?,
                    config_revision: r.get(3)?,
                    success_count: r.get(4)?,
                    failure_count: r.get(5)?,
                    median_rtt_ms: r.get(6)?,
                    updated_at_unix_ms: r.get(7)?,
                    expires_at_unix_ms: r.get(8)?,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    /// Purges all expired network memory records at `now_ms` and returns count deleted.
    pub fn purge_expired_network_memory(&self, now_ms: i64) -> Result<usize, NexusError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM network_profiles WHERE expires_at_unix_ms <= ?1",
            params![now_ms],
        )
        .map_err(db_err)
    }

    /// Deletes all network memory records for a specific `network_alias`.
    pub fn delete_network_memory(&self, network_alias: &str) -> Result<usize, NexusError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM network_profiles WHERE network_alias = ?1",
            params![network_alias],
        )
        .map_err(db_err)
    }

    /// Clears the entire local network memory table.
    pub fn clear_all_network_memory(&self) -> Result<usize, NexusError> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM network_profiles", [])
            .map_err(db_err)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, NexusError> {
        self.conn
            .lock()
            .map_err(|_| NexusError::Internal("SQLite mutex poisoned".to_string()))
    }
}

fn verify_and_decode_snapshot(
    revision: ConfigRevision,
    stored_sha: &str,
    config_json: &str,
) -> Result<ConfigSnapshot, NexusError> {
    let actual_sha = hex_lower(&Sha256::digest(config_json.as_bytes()));
    if actual_sha != stored_sha {
        return Err(NexusError::Internal(format!(
            "snapshot integrity failure for revision {revision}: expected sha256 '{stored_sha}', got '{actual_sha}'"
        )));
    }
    let config: NexusConfig = serde_json::from_str(config_json).map_err(|err| {
        NexusError::Internal(format!("corrupted JSON in revision {revision}: {err}"))
    })?;
    ConfigSnapshot::try_new(revision, config)
}

fn db_err(err: rusqlite::Error) -> NexusError {
    NexusError::Internal(format!("SQLite storage error: {err}"))
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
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
    use nexus_types::{CoreMode, ErrorCode};

    use super::*;

    #[test]
    fn migrates_commits_revisions_and_rejects_stale_expected_revision() {
        let store = match NexusStorage::open_in_memory() {
            Ok(s) => s,
            Err(e) => panic!("open_in_memory failed: {e}"),
        };
        assert_eq!(store.schema_version().ok(), Some(LATEST_DB_SCHEMA_VERSION));

        let snap1 = match store.commit_revision(None, NexusConfig::default(), "initial") {
            Ok(s) => s,
            Err(e) => panic!("commit 1 failed: {e}"),
        };
        assert_eq!(snap1.revision, 1);

        // Stale expected_revision (None instead of Some(1)) must fail with Conflict.
        let conflict = store.commit_revision(None, NexusConfig::default(), "stale");
        assert!(conflict.is_err());
        if let Err(e) = conflict {
            assert_eq!(e.code(), ErrorCode::Conflict);
        }

        let cfg2 = NexusConfig {
            mode: CoreMode::Expert,
            ..NexusConfig::default()
        };
        let snap2 = match store.commit_revision(Some(1), cfg2, "switch to expert") {
            Ok(s) => s,
            Err(e) => panic!("commit 2 failed: {e}"),
        };
        assert_eq!(snap2.revision, 2);

        let latest = match store.latest_revision() {
            Ok(Some(s)) => s,
            other => panic!("expected Some(snap2), got {other:?}"),
        };
        assert_eq!(latest.revision, 2);
        assert_eq!(latest.config.mode, CoreMode::Expert);
    }

    #[test]
    fn detects_corrupted_snapshot_and_recovers_after_interrupted_write() {
        let db_path = std::env::temp_dir().join(format!(
            "nexus-storage-integrity-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&db_path);

        let store = match NexusStorage::open(&db_path) {
            Ok(s) => s,
            Err(e) => panic!("open failed: {e}"),
        };
        let snap1 = match store.commit_revision(None, NexusConfig::default(), "known-good") {
            Ok(s) => s,
            Err(e) => panic!("commit 1 failed: {e}"),
        };

        // Simulate an interrupted/rolled-back write via explicit uncommitted transaction.
        {
            let mut conn = match store.lock_conn() {
                Ok(c) => c,
                Err(e) => panic!("lock failed: {e}"),
            };
            let tx = match conn.transaction() {
                Ok(t) => t,
                Err(e) => panic!("tx failed: {e}"),
            };
            assert!(
                tx.execute(
                    "INSERT INTO config_revisions (revision, sha256, config_json, created_at_unix_ms)
                     VALUES (99, 'bad', '{}', 0)",
                    [],
                )
                .is_ok()
            );
            // Drop `tx` without commit -> automatic rollback.
        }

        let latest = match store.latest_revision() {
            Ok(Some(s)) => s,
            other => panic!("expected known-good rev 1 after rollback, got {other:?}"),
        };
        assert_eq!(latest.revision, snap1.revision);

        // Now tamper with snapshot row directly to verify SHA256 corruption detection.
        {
            let conn = match store.lock_conn() {
                Ok(c) => c,
                Err(e) => panic!("lock failed: {e}"),
            };
            assert!(
                conn.execute(
                    "UPDATE snapshots SET config_json = '{\"tampered\":true}' WHERE revision = 1",
                    [],
                )
                .is_ok()
            );
        }

        let list = match store.list_snapshots() {
            Ok(l) => l,
            Err(e) => panic!("list_snapshots failed: {e}"),
        };
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].integrity, SnapshotIntegrity::Corrupted);
        assert!(store.load_snapshot(list[0].id).is_err());

        drop(store);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("sqlite-shm"));
    }

    #[test]
    fn network_memory_enforces_ttl_profile_isolation_and_deletion() {
        let store = match NexusStorage::open_in_memory() {
            Ok(s) => s,
            Err(e) => panic!("open_in_memory failed: {e}"),
        };

        let rec_home = NetworkProfileMemory {
            network_alias: "net-home-a".to_string(),
            profile_name: "general".to_string(),
            backend_id: "zapret2".to_string(),
            config_revision: 1,
            success_count: 15,
            failure_count: 1,
            median_rtt_ms: Some(38),
            updated_at_unix_ms: 1_000,
            expires_at_unix_ms: 5_000,
        };
        let rec_work = NetworkProfileMemory {
            network_alias: "net-work-b".to_string(),
            profile_name: "alt2".to_string(),
            backend_id: "zapret2".to_string(),
            config_revision: 1,
            success_count: 10,
            failure_count: 0,
            median_rtt_ms: Some(25),
            updated_at_unix_ms: 1_000,
            expires_at_unix_ms: 10_000,
        };

        assert!(store.upsert_network_memory(&rec_home).is_ok());
        assert!(store.upsert_network_memory(&rec_work).is_ok());

        // Unknown network returns empty (no false inference).
        assert_eq!(
            store.list_network_memory("net-unknown", 2_000).ok(),
            Some(vec![])
        );

        // Isolation between networks.
        let home_list = store
            .list_network_memory("net-home-a", 2_000)
            .unwrap_or_default();
        assert_eq!(home_list.len(), 1);
        assert_eq!(home_list[0].profile_name, "general");

        // Expiry at t=6000 hides & purges net-home-a while keeping net-work-b.
        assert_eq!(
            store.list_network_memory("net-home-a", 6_000).ok(),
            Some(vec![])
        );
        assert_eq!(store.purge_expired_network_memory(6_000).ok(), Some(1));
        assert_eq!(
            store
                .list_network_memory("net-work-b", 6_000)
                .map(|v| v.len())
                .ok(),
            Some(1)
        );

        // Explicit deletion removes remaining data.
        assert_eq!(store.delete_network_memory("net-work-b").ok(), Some(1));
        assert_eq!(
            store.list_network_memory("net-work-b", 6_000).ok(),
            Some(vec![])
        );
    }
}
