use crate::analyzers::common::{AnalysisReport, Finding, SignatureInfo, Verdict};
use crate::integrations::clamav::ClamAvResult;
use crate::integrations::virustotal::VirusTotalResult;
use anyhow::Result;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Stored scan record combining local static analysis with optional ClamAV and VirusTotal outcomes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub id: i64,
    pub file_path: String,
    pub file_name: String,
    pub file_size: u64,
    pub sha256: String,
    pub sha512: String,
    pub file_type: String,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub summary: String,
    pub signature_info: Option<SignatureInfo>,
    pub findings: Vec<Finding>,
    pub clamav: Option<ClamAvResult>,
    pub virustotal: Option<VirusTotalResult>,
    pub quarantined: bool,
    pub quarantine_path: Option<String>,
    pub deleted: bool,
    pub scanned_at: String,
}

#[derive(Clone)]
pub struct Storage {
    conn: Arc<Mutex<Connection>>,
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA cache_size = -1024;
             PRAGMA temp_store = FILE;
             PRAGMA foreign_keys = ON;",
        )?;
        let storage = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        storage.init_schema()?;
        Ok(storage)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let storage = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        storage.init_schema()?;
        Ok(storage)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL,
                file_name TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                sha512 TEXT NOT NULL DEFAULT '',
                file_type TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                summary TEXT NOT NULL,
                signature_json TEXT,
                findings_json TEXT NOT NULL,
                clamav_json TEXT,
                vt_json TEXT,
                quarantined INTEGER NOT NULL DEFAULT 0,
                quarantine_path TEXT,
                deleted INTEGER NOT NULL DEFAULT 0,
                scanned_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(sha256);
            CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at);
            CREATE INDEX IF NOT EXISTS idx_scans_file_path ON scans(file_path, id DESC);
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );",
        )?;
        Ok(())
    }

    pub fn insert_scan(&self, report: &AnalysisReport) -> Result<ScanRecord> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let sig_json = report
            .signature_info
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let findings_json = serde_json::to_string(&report.findings)?;
        let scanned_at = report.scanned_at.to_rfc3339();

        conn.execute(
            "INSERT INTO scans (
                file_path, file_name, file_size, sha256, sha512, file_type,
                verdict, risk_score, summary, signature_json, findings_json, scanned_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                report.file_path,
                report.file_name,
                report.file_size as i64,
                report.sha256,
                report.sha512,
                report.detected_type,
                report.verdict.as_str(),
                report.risk_score as i64,
                report.summary,
                sig_json,
                findings_json,
                scanned_at
            ],
        )?;
        let id = conn.last_insert_rowid();
        drop(conn);
        Ok(self.get_scan(id)?.expect("newly inserted row must exist"))
    }

    pub fn get_scan(&self, id: i64) -> Result<Option<ScanRecord>> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, file_path, file_name, file_size, sha256, sha512, file_type,
                    verdict, risk_score, summary, signature_json, findings_json,
                    clamav_json, vt_json, quarantined, quarantine_path, deleted, scanned_at
             FROM scans WHERE id = ?1",
        )?;
        let rec = stmt.query_row(params![id], row_to_record).optional()?;
        Ok(rec)
    }

    /// Returns the cached verdict when `file_path` has already been scanned at the exact same
    /// `file_size` and its previous `scanned_at` timestamp is at or after `modified_utc`.
    pub fn find_unchanged_scan(
        &self,
        file_path: &str,
        file_size: u64,
        modified_utc: DateTime<Utc>,
    ) -> Result<Option<Verdict>> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT verdict, scanned_at FROM scans
             WHERE deleted = 0 AND file_path = ?1 AND file_size = ?2
             ORDER BY id DESC LIMIT 1",
        )?;
        let row: Option<(String, String)> = stmt
            .query_row(params![file_path, file_size as i64], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        let Some((verdict_str, scanned_at_str)) = row else {
            return Ok(None);
        };
        let Ok(scanned_at) = DateTime::parse_from_rfc3339(&scanned_at_str) else {
            return Ok(None);
        };
        if scanned_at.with_timezone(&Utc) >= modified_utc {
            Ok(Some(Verdict::from_str_lossy(&verdict_str)))
        } else {
            Ok(None)
        }
    }

    pub fn list_scans(
        &self,
        verdict_filter: Option<&str>,
        search_query: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ScanRecord>> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let v_filter = verdict_filter
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
        let q_filter = search_query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_ascii_lowercase()));

        let mut sql = String::from(
            "SELECT id, file_path, file_name, file_size, sha256, sha512, file_type,
                    verdict, risk_score, summary, signature_json, findings_json,
                    clamav_json, vt_json, quarantined, quarantine_path, deleted, scanned_at
             FROM scans WHERE 1=1",
        );

        let mut dyn_params: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if let Some(v) = v_filter {
            sql.push_str(&format!(" AND LOWER(verdict) = LOWER(?{})", dyn_params.len() + 1));
            dyn_params.push(Box::new(v.to_string()));
        }
        if let Some(q) = q_filter {
            let idx = dyn_params.len() + 1;
            sql.push_str(&format!(
                " AND (LOWER(file_name) LIKE ?{0} OR LOWER(sha256) LIKE ?{0} OR LOWER(summary) LIKE ?{0})",
                idx
            ));
            dyn_params.push(Box::new(q));
        }
        sql.push_str(&format!(
            " ORDER BY id DESC LIMIT ?{}",
            dyn_params.len() + 1
        ));
        dyn_params.push(Box::new(limit.min(500) as i64));

        let mut stmt = conn.prepare(&sql)?;
        let refs: Vec<&dyn rusqlite::ToSql> = dyn_params.iter().map(|b| b.as_ref()).collect();
        let rows = stmt.query_map(refs.as_slice(), row_to_record)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn update_clamav_result(&self, id: i64, res: &ClamAvResult) -> Result<()> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let json = serde_json::to_string(res)?;
        conn.execute(
            "UPDATE scans SET clamav_json = ?1 WHERE id = ?2",
            params![json, id],
        )?;
        Ok(())
    }

    pub fn update_vt_result(&self, id: i64, res: &VirusTotalResult) -> Result<()> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let json = serde_json::to_string(res)?;
        conn.execute(
            "UPDATE scans SET vt_json = ?1 WHERE id = ?2",
            params![json, id],
        )?;
        Ok(())
    }

    pub fn mark_quarantined(&self, id: i64, quarantine_path: &str) -> Result<()> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        conn.execute(
            "UPDATE scans SET quarantined = 1, quarantine_path = ?1 WHERE id = ?2",
            params![quarantine_path, id],
        )?;
        Ok(())
    }

    pub fn mark_restored(&self, id: i64, restored_path: &str) -> Result<()> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        conn.execute(
            "UPDATE scans SET quarantined = 0, quarantine_path = NULL, file_path = ?1 WHERE id = ?2",
            params![restored_path, id],
        )?;
        Ok(())
    }

    pub fn mark_deleted(&self, id: i64) -> Result<()> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        conn.execute(
            "UPDATE scans SET deleted = 1, quarantined = 0 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    /// Removes non-quarantined scan history records while preserving quarantined entries.
    pub fn clear_history(&self) -> Result<usize> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let removed = conn.execute("DELETE FROM scans WHERE quarantined = 0", [])?;
        Ok(removed)
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let val = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Checks whether the exact `(sha256, file_path)` was already scanned within `within_secs`.
    pub fn recent_hash_seen(&self, sha256: &str, file_path: &str, within_secs: i64) -> Result<bool> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let latest: Option<String> = conn
            .query_row(
                "SELECT scanned_at FROM scans WHERE sha256 = ?1 AND file_path = ?2 ORDER BY id DESC LIMIT 1",
                params![sha256, file_path],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(ts) = latest {
            if let Ok(dt) = DateTime::parse_from_rfc3339(&ts) {
                let elapsed = Utc::now().signed_duration_since(dt.with_timezone(&Utc));
                return Ok(elapsed.num_seconds() <= within_secs);
            }
        }
        Ok(false)
    }
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScanRecord> {
    let verdict_str: String = row.get(7)?;
    let sig_json: Option<String> = row.get(10)?;
    let findings_json: String = row.get(11)?;
    let clamav_json: Option<String> = row.get(12)?;
    let vt_json: Option<String> = row.get(13)?;

    let signature_info: Option<SignatureInfo> = sig_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    let findings: Vec<Finding> = serde_json::from_str(&findings_json).unwrap_or_default();
    let clamav: Option<ClamAvResult> = clamav_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    let virustotal: Option<VirusTotalResult> = vt_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());

    Ok(ScanRecord {
        id: row.get(0)?,
        file_path: row.get(1)?,
        file_name: row.get(2)?,
        file_size: row.get::<_, i64>(3)? as u64,
        sha256: row.get(4)?,
        sha512: row.get(5)?,
        file_type: row.get(6)?,
        verdict: Verdict::from_str_lossy(&verdict_str),
        risk_score: row.get::<_, i64>(8)? as u8,
        summary: row.get(9)?,
        signature_info,
        findings,
        clamav,
        virustotal,
        quarantined: row.get::<_, i64>(14)? != 0,
        quarantine_path: row.get(15)?,
        deleted: row.get::<_, i64>(16)? != 0,
        scanned_at: row.get(17)?,
    })
}
