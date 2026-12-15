use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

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
        vec!["clamdscan.exe", "clamscan.exe"]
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
            r"C:\Program Files\ClamAV\clamdscan.exe",
            r"C:\Program Files\ClamAV\clamscan.exe",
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
    let Some(bin) = find_clamav_binary(custom_path) else {
        return ClamAvResult {
            status: ClamAvStatus::NotInstalled,
            signature: None,
            raw_output: "ClamAV (clamscan/clamdscan) was not found. Install via `winget install Cisco.ClamAV` and run `freshclam`.".to_string(),
            scanned_at: Utc::now(),
        };
    };

    let mut cmd = Command::new(&bin);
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
