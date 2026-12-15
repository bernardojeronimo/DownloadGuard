use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use reqwest::multipart;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

const KEYRING_SERVICE: &str = "DownloadGuard";
const KEYRING_USER: &str = "virustotal_api_key";
const DEFAULT_VT_BASE_URL: &str = "https://www.virustotal.com";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VirusTotalStats {
    pub malicious: u64,
    pub suspicious: u64,
    pub harmless: u64,
    pub undetected: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind")]
pub enum VirusTotalStatus {
    Found {
        stats: VirusTotalStats,
        gui_url: String,
    },
    NotFound,
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirusTotalResult {
    pub status: VirusTotalStatus,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirusTotalUploadResult {
    pub analysis_id: String,
    pub uploaded_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct VtFileResponse {
    data: VtFileData,
}

#[derive(Deserialize)]
struct VtFileData {
    attributes: VtFileAttributes,
}

#[derive(Deserialize)]
struct VtFileAttributes {
    last_analysis_stats: VtRawStats,
}

#[derive(Deserialize)]
struct VtRawStats {
    #[serde(default)]
    malicious: u64,
    #[serde(default)]
    suspicious: u64,
    #[serde(default)]
    harmless: u64,
    #[serde(default)]
    undetected: u64,
}

#[derive(Deserialize)]
struct VtUploadResponse {
    data: VtUploadData,
}

#[derive(Deserialize)]
struct VtUploadData {
    id: String,
}

/// Permission-gated VirusTotal API v3 client.
/// - Production client uses HTTPS with strict TLS certificate validation (`native-tls` / Windows SChannel).
/// - `check_hash` calls ONLY `GET /api/v3/files/{sha256}` (never uploads file contents).
/// - `upload_file` refuses unless `explicit_user_confirmed == true`.
#[derive(Clone)]
pub struct VirusTotalClient {
    http: reqwest::Client,
    base_url: String,
    api_key: String,
}

impl VirusTotalClient {
    pub fn new(api_key: impl Into<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .https_only(true)
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            http,
            base_url: DEFAULT_VT_BASE_URL.to_string(),
            api_key: api_key.into(),
        })
    }

    /// Constructor allowing custom base URL for local mock HTTP server testing.
    pub fn with_base_url(base_url: impl Into<String>, api_key: impl Into<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            api_key: api_key.into(),
        })
    }

    /// Queries VirusTotal ONLY by SHA-256 hash (`GET /api/v3/files/{sha256}`).
    pub async fn check_hash(&self, sha256: &str) -> Result<VirusTotalResult> {
        let clean_hash = sha256.trim().to_ascii_lowercase();
        if clean_hash.len() != 64 || !clean_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("Invalid SHA-256 hash supplied to VirusTotal check_hash.");
        }
        if self.api_key.trim().is_empty() {
            bail!("VirusTotal API key is not configured.");
        }

        let url = format!("{}/api/v3/files/{}", self.base_url, clean_hash);
        let resp = self
            .http
            .get(&url)
            .header("x-apikey", self.api_key.trim())
            .send()
            .await?;

        let status = resp.status();
        if status.as_u16() == 404 {
            return Ok(VirusTotalResult {
                status: VirusTotalStatus::NotFound,
                checked_at: Utc::now(),
            });
        }
        if status.as_u16() == 401 || status.as_u16() == 403 {
            return Ok(VirusTotalResult {
                status: VirusTotalStatus::Error {
                    message: "VirusTotal rejected the API key (401/403).".to_string(),
                },
                checked_at: Utc::now(),
            });
        }
        if status.as_u16() == 429 {
            return Ok(VirusTotalResult {
                status: VirusTotalStatus::Error {
                    message: "VirusTotal API rate limit exceeded (429).".to_string(),
                },
                checked_at: Utc::now(),
            });
        }
        if !status.is_success() {
            return Ok(VirusTotalResult {
                status: VirusTotalStatus::Error {
                    message: format!("VirusTotal returned HTTP {}.", status),
                },
                checked_at: Utc::now(),
            });
        }

        let parsed: VtFileResponse = resp.json().await?;
        let raw = parsed.data.attributes.last_analysis_stats;
        let stats = VirusTotalStats {
            malicious: raw.malicious,
            suspicious: raw.suspicious,
            harmless: raw.harmless,
            undetected: raw.undetected,
        };
        Ok(VirusTotalResult {
            status: VirusTotalStatus::Found {
                stats,
                gui_url: format!("https://www.virustotal.com/gui/file/{}", clean_hash),
            },
            checked_at: Utc::now(),
        })
    }

    /// Uploads a file to VirusTotal ONLY when `explicit_user_confirmed` is true.
    pub async fn upload_file(
        &self,
        path: &Path,
        explicit_user_confirmed: bool,
    ) -> Result<VirusTotalUploadResult> {
        if !explicit_user_confirmed {
            return Err(anyhow!(
                "Refusing VirusTotal file upload: explicit user confirmation is required."
            ));
        }
        if self.api_key.trim().is_empty() {
            bail!("VirusTotal API key is not configured.");
        }

        let meta = tokio::fs::metadata(path).await?;
        if meta.len() > 32 * 1024 * 1024 {
            bail!("File exceeds standard 32 MiB VirusTotal upload limit (SHA-256 hash lookup still works for any size).");
        }
        let bytes = tokio::fs::read(path).await?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sample.bin")
            .to_string();

        let part = multipart::Part::bytes(bytes).file_name(file_name);
        let form = multipart::Form::new().part("file", part);

        let url = format!("{}/api/v3/files", self.base_url);
        let resp = self
            .http
            .post(&url)
            .header("x-apikey", self.api_key.trim())
            .multipart(form)
            .send()
            .await?;

        if !resp.status().is_success() {
            let code = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("VirusTotal upload failed ({}): {}", code, text);
        }

        let parsed: VtUploadResponse = resp.json().await?;
        Ok(VirusTotalUploadResult {
            analysis_id: parsed.data.id,
            uploaded_at: Utc::now(),
        })
    }
}

/// Saves the VirusTotal API key securely in the OS credential store (Windows Credential Manager).
pub fn save_api_key(api_key: &str) -> Result<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)?;
    entry.set_password(api_key.trim())?;
    Ok(())
}

/// Loads the VirusTotal API key from Windows Credential Manager (with optional env var fallback).
pub fn load_api_key() -> Option<String> {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
        if let Ok(secret) = entry.get_password() {
            if !secret.trim().is_empty() {
                return Some(secret);
            }
        }
    }
    if let Ok(env_key) = std::env::var("VT_API_KEY") {
        if !env_key.trim().is_empty() {
            return Some(env_key);
        }
    }
    None
}

/// Removes the stored VirusTotal API key from Windows Credential Manager.
pub fn delete_api_key() -> Result<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)?;
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(anyhow!("Failed to clear VirusTotal API key: {}", e)),
    }
}

pub fn has_api_key() -> bool {
    load_api_key().is_some()
}
