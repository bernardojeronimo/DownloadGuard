use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Application configuration for DownloadGuard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub watch_dir: PathBuf,
    pub port: u16,
    pub data_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub clamav_path: Option<String>,
    pub autostart: bool,
}

impl AppConfig {
    /// Constructs default configuration anchored in user local app data and Downloads.
    pub fn default_with_overrides(watch_override: Option<PathBuf>, port_override: Option<u16>) -> Self {
        let data_dir = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("DownloadGuard");
        let quarantine_dir = data_dir.join("quarantine");
        let watch_dir = watch_override.unwrap_or_else(default_downloads_dir);
        let port = port_override.unwrap_or(17432);

        Self {
            watch_dir,
            port,
            data_dir,
            quarantine_dir,
            clamav_path: None,
            autostart: false,
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("scans.db")
    }

    pub fn daemon_state_path(&self) -> PathBuf {
        self.data_dir.join("daemon.json")
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(&self.quarantine_dir)?;
        Ok(())
    }
}

/// Returns the user's Downloads directory with fallback to %USERPROFILE%\Downloads.
pub fn default_downloads_dir() -> PathBuf {
    if let Some(dir) = dirs::download_dir() {
        return dir;
    }
    if let Some(home) = dirs::home_dir() {
        return home.join("Downloads");
    }
    PathBuf::from("Downloads")
}

/// Persisted daemon connection metadata used by `--handle-uri` to forward actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonState {
    pub port: u16,
    pub token: String,
    pub pid: u32,
}

impl DaemonState {
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let state: Self = serde_json::from_str(&text)?;
        Ok(state)
    }
}
