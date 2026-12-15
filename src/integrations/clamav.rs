use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

static CLAMAV_SCAN_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Result status from an on-demand ClamAV scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail")]
pub enum ClamAvStatus {
    Clean,
    Infected(String),
    Error(String),
    NotInstalled,
}

/// Persisted ClamAV scan record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClamAvResult {
    pub status: ClamAvStatus,
    pub signature: Option<String>,
    pub raw_output: String,
    pub scanned_at: DateTime<Utc>,
}

/// Locates `clamdscan` or `clamscan` from explicit config, PATH, or default Windows install location.
pub fn find_clamav_binary(custom_path: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
        let candidate = PathBuf::from(p);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    let candidates = if cfg!(windows) {
        vec!["clamscan.exe", "clamdscan.exe"]
    } else {
        vec!["clamdscan", "clamscan"]
    };

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for bin in &candidates {
                let p = dir.join(bin);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }

    #[cfg(windows)]
    {
        for p in [
            r"C:\Program Files\ClamAV\clamscan.exe",
            r"C:\Program Files\ClamAV\clamdscan.exe",
            r"C:\ProgramData\chocolatey\bin\clamscan.exe",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
    }

    None
}

fn dir_has_definitions(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.path()
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("cvd") || ext.eq_ignore_ascii_case("cld"))
    })
}

/// Returns the user-accessible DownloadGuard ClamAV signature database directory (or system DB if populated).
pub fn default_clamav_db_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let sys_db = PathBuf::from(r"C:\Program Files\ClamAV\database");
        if dir_has_definitions(&sys_db) {
            return sys_db;
        }
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("DownloadGuard")
        .join("clamav-db")
}

/// Returns true if ClamAV signature files (.cvd/.cld) exist in the active database directory.
pub fn has_clamav_definitions() -> bool {
    dir_has_definitions(&default_clamav_db_dir())
}

/// Locates `freshclam` from custom ClamAV path sibling, PATH, or default Windows install folder.
pub fn find_freshclam_binary(custom_clamav_path: Option<&str>) -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "freshclam.exe"
    } else {
        "freshclam"
    };

    if let Some(p) = custom_clamav_path.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(parent) = Path::new(p).parent() {
            let sibling = parent.join(bin_name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(bin_name);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    #[cfg(windows)]
    {
        let default_bin = PathBuf::from(r"C:\Program Files\ClamAV\freshclam.exe");
        if default_bin.is_file() {
            return Some(default_bin);
        }
    }

    None
}

/// Downloads or updates ClamAV virus definitions into DownloadGuard's local data directory via `freshclam`.
pub fn update_clamav_definitions(custom_clamav_path: Option<&str>) -> Result<String> {
    let Some(freshclam) = find_freshclam_binary(custom_clamav_path) else {
        bail!("freshclam was not found. Install ClamAV via `winget install Cisco.ClamAV`.");
    };

    let base_dir = dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("DownloadGuard");
    let db_dir = base_dir.join("clamav-db");
    let conf_dir = base_dir.join("clamav");
    std::fs::create_dir_all(&db_dir)?;
    std::fs::create_dir_all(&conf_dir)?;

    let conf_path = conf_dir.join("freshclam.conf");
    let db_dir_posix = db_dir.to_string_lossy().replace('\\', "/");
    let conf_body = format!(
        "DatabaseMirror database.clamav.net\nDatabaseDirectory \"{}\"\nChecks 24\n",
        db_dir_posix
    );
    std::fs::write(&conf_path, conf_body)?;

    let mut cmd = Command::new(&freshclam);
    cmd.arg(format!("--config-file={}", conf_path.display()))
        .arg(format!("--datadir={}", db_dir.display()));

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let out = cmd.output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{}\n{}", stdout.trim(), stderr.trim()).trim().to_string();

    if !out.status.success() {
        bail!(
            "freshclam failed (exit {:?}): {}",
            out.status.code(),
            if combined.is_empty() {
                "unknown error".to_string()
            } else {
                combined
            }
        );
    }

    Ok(if combined.is_empty() {
        format!("ClamAV definitions updated in {}", db_dir.display())
    } else {
        combined
    })
}

/// Parses `clamscan` / `clamdscan` exit codes (0 = clean, 1 = infected, 2 = error) and stdout/stderr.
pub fn parse_clamav_output(exit_code: i32, stdout: &str, stderr: &str) -> ClamAvResult {
    let combined = if stderr.trim().is_empty() {
        stdout.trim().to_string()
    } else if stdout.trim().is_empty() {
        stderr.trim().to_string()
    } else {
        format!("{}\n{}", stdout.trim(), stderr.trim())
    };

    match exit_code {
        0 => ClamAvResult {
            status: ClamAvStatus::Clean,
            signature: None,
            raw_output: combined,
            scanned_at: Utc::now(),
        },
        1 => {
            let sig = extract_signature(stdout)
                .or_else(|| extract_signature(stderr))
                .unwrap_or_else(|| "Unknown.Threat".to_string());
            ClamAvResult {
                status: ClamAvStatus::Infected(sig.clone()),
                signature: Some(sig),
                raw_output: combined,
                scanned_at: Utc::now(),
            }
        }
        code => {
            let msg = if combined.is_empty() {
                format!("ClamAV exited with error code {}", code)
            } else {
                combined.clone()
            };
            ClamAvResult {
                status: ClamAvStatus::Error(msg),
                signature: None,
                raw_output: combined,
                scanned_at: Utc::now(),
            }
        }
    }
}

fn extract_signature(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(before_found) = trimmed.strip_suffix(" FOUND") {
            // Format: `<file_path>: <SignatureName> FOUND` (note Windows paths contain `C:\`)
            if let Some((_, sig)) = before_found.rsplit_once(':') {
                let s = sig.trim();
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

/// Runs ClamAV on a single file strictly on user request, suppressing console windows on Windows.
pub fn run_clamav_scan(file_path: &Path, custom_path: Option<&str>) -> ClamAvResult {
    run_clamav_scan_with_options(file_path, custom_path, false)
}

/// Runs ClamAV with optional Low-RAM mode (`daily.cvd` only) and serialized execution so concurrent
/// scans never spawn multiple ~1 GB `clamscan` processes at once.
pub fn run_clamav_scan_with_options(
    file_path: &Path,
    custom_path: Option<&str>,
    low_ram_mode: bool,
) -> ClamAvResult {
    let _guard = CLAMAV_SCAN_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let Some(bin) = find_clamav_binary(custom_path) else {
        return ClamAvResult {
            status: ClamAvStatus::NotInstalled,
            signature: None,
            raw_output: "ClamAV (clamscan/clamdscan) was not found. Install via `winget install Cisco.ClamAV` and run `freshclam`.".to_string(),
            scanned_at: Utc::now(),
        };
    };

    let is_clamscan = bin
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().starts_with("clamscan"));

    let mut cmd = Command::new(&bin);
    if is_clamscan {
        let db_dir = default_clamav_db_dir();
        if !dir_has_definitions(&db_dir) {
            return ClamAvResult {
                status: ClamAvStatus::Error(
                    "ClamAV virus definitions not downloaded yet. Open Settings and click 'Update ClamAV Definitions' (or run freshclam).".to_string(),
                ),
                signature: None,
                raw_output: format!("No .cvd/.cld definitions found in {}", db_dir.display()),
                scanned_at: Utc::now(),
            };
        }

        let db_target = if low_ram_mode {
            ["daily.cvd", "daily.cld"]
                .iter()
                .map(|f| db_dir.join(f))
                .find(|p| p.is_file())
                .unwrap_or_else(|| db_dir.clone())
        } else {
            db_dir
        };

        cmd.arg(format!("--database={}", db_target.display()))
            .arg("--phishing-sigs=no")
            .arg("--phishing-scan-urls=no")
            .arg("--scan-mail=no")
            .arg("--scan-image-fuzzy-hash=no")
            .arg("--disable-cache")
            .arg("--force-to-disk=yes")
            .arg("--pcre-max-filesize=16M")
            .arg("--max-filesize=200M")
            .arg("--max-scansize=100M")
            .arg("--max-scantime=30000");
    }
    cmd.arg("--no-summary").arg(file_path);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    match cmd.output() {
        Ok(out) => {
            let code = out.status.code().unwrap_or(2);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            parse_clamav_output(code, &stdout, &stderr)
        }
        Err(e) => ClamAvResult {
            status: ClamAvStatus::Error(format!("Failed to launch {}: {}", bin.display(), e)),
            signature: None,
            raw_output: e.to_string(),
            scanned_at: Utc::now(),
        },
    }
}
