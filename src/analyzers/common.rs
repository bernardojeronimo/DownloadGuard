use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Overall risk classification for an analyzed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Clean => "Clean",
            Verdict::Suspicious => "Suspicious",
            Verdict::Malicious => "Malicious",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "malicious" => Verdict::Malicious,
            "suspicious" => Verdict::Suspicious,
            _ => Verdict::Clean,
        }
    }
}

/// Severity level of an individual static analysis finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Individual finding produced by an analyzer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub code: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

impl Finding {
    pub fn new(
        code: impl Into<String>,
        severity: Severity,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity,
            title: title.into(),
            detail: detail.into(),
        }
    }
}

/// Cryptographic signature and certificate verification status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum SignatureStatus {
    NotApplicable,
    Unsigned,
    Valid,
    Invalid,
    Untrusted,
}

/// Digital signature and certificate summary for executables or signed documents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    pub signer: Option<String>,
    pub detail: String,
}

/// Complete offline static analysis report for a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub file_path: String,
    pub file_name: String,
    pub file_size: u64,
    pub sha256: String,
    pub sha512: String,
    pub detected_type: String,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub summary: String,
    pub signature_info: Option<SignatureInfo>,
    pub findings: Vec<Finding>,
    pub scanned_at: DateTime<Utc>,
}

/// Sniffed file format category based on leading magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MagicKind {
    Pdf,
    Zip,
    Ole2,
    Rar4,
    Rar5,
    Gzip,
    PeExecutable,
    ElfExecutable,
    MachO,
    LnkShortcut,
    Tar,
    Unknown,
}

impl MagicKind {
    pub fn label(&self) -> &'static str {
        match self {
            MagicKind::Pdf => "PDF",
            MagicKind::Zip => "ZIP/OOXML",
            MagicKind::Ole2 => "OLE2 Legacy Office",
            MagicKind::Rar4 => "RAR4 Archive",
            MagicKind::Rar5 => "RAR5 Archive",
            MagicKind::Gzip => "GZIP/TAR.GZ",
            MagicKind::PeExecutable => "Windows PE Executable",
            MagicKind::ElfExecutable => "ELF Executable",
            MagicKind::MachO => "Mach-O Executable",
            MagicKind::LnkShortcut => "Windows Shortcut (LNK)",
            MagicKind::Tar => "TAR Archive",
            MagicKind::Unknown => "Text/Generic",
        }
    }

    pub fn is_executable_binary(&self) -> bool {
        matches!(
            self,
            MagicKind::PeExecutable | MagicKind::ElfExecutable | MagicKind::MachO
        )
    }
}

/// Computes SHA-256 and SHA-512 hex digests in a single streaming pass.
pub fn hash_file(path: &Path) -> Result<(String, String, u64)> {
    let mut file = File::open(path)?;
    let mut hasher256 = Sha256::new();
    let mut hasher512 = Sha512::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher256.update(&buf[..n]);
        hasher512.update(&buf[..n]);
        total += n as u64;
    }
    Ok((
        hex::encode(hasher256.finalize()),
        hex::encode(hasher512.finalize()),
        total,
    ))
}

/// Reads Windows Mark-of-the-Web (Zone.Identifier ADS) provenance if available.
pub fn read_motw_zone_identifier(path: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        let ads_path = format!("{}:Zone.Identifier", path.to_string_lossy());
        if let Ok(content) = std::fs::read_to_string(&ads_path) {
            for line in content.lines() {
                if let Some(val) = line.trim().strip_prefix("ZoneId=") {
                    return match val.trim() {
                        "3" => Some("Internet download (ZoneId=3)".to_string()),
                        "4" => Some("Restricted site download (ZoneId=4)".to_string()),
                        "2" => Some("Trusted sites zone (ZoneId=2)".to_string()),
                        "1" => Some("Local intranet zone (ZoneId=1)".to_string()),
                        other => Some(format!("ZoneId={}", other)),
                    };
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// Sniffs magic bytes from the initial file buffer (at least 512 bytes recommended).
pub fn sniff_magic(buf: &[u8]) -> MagicKind {
    if buf.starts_with(b"%PDF-") {
        return MagicKind::Pdf;
    }
    if buf.starts_with(b"Rar!\x1A\x07\x01\x00") {
        return MagicKind::Rar5;
    }
    if buf.starts_with(b"Rar!\x1A\x07\x00") {
        return MagicKind::Rar4;
    }
    if buf.starts_with(b"PK\x03\x04")
        || buf.starts_with(b"PK\x05\x06")
        || buf.starts_with(b"PK\x07\x08")
    {
        return MagicKind::Zip;
    }
    if buf.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return MagicKind::Ole2;
    }
    if buf.starts_with(&[0x1F, 0x8B, 0x08]) {
        return MagicKind::Gzip;
    }
    if buf.starts_with(b"MZ") && buf.len() >= 2 {
        // Distinguish real/synthetic PE stubs from accidental "MZ" plain text if possible;
        // magic-byte mismatch analyzer handles extension context carefully.
        return MagicKind::PeExecutable;
    }
    if buf.starts_with(b"\x7FELF") {
        return MagicKind::ElfExecutable;
    }
    if buf.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || buf.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || buf.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || buf.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || buf.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
    {
        return MagicKind::MachO;
    }
    if buf.len() >= 20
        && buf[0..8] == [0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]
    {
        return MagicKind::LnkShortcut;
    }
    if buf.len() > 262 && &buf[257..262] == b"ustar" {
        return MagicKind::Tar;
    }
    MagicKind::Unknown
}

/// Computes Shannon entropy (0.0 ..= 8.0) of a byte slice.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub const DANGEROUS_EXTENSIONS: &[&str] = &[
    "exe", "dll", "scr", "com", "pif", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "hta", "lnk", "msi", "msp", "iso", "img", "vhd", "vhdx", "jar", "cpl", "reg",
    "inf", "scf", "url", "chm",
];

pub const DOCUMENT_OR_MEDIA_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "rtf", "odt", "jpg", "jpeg",
    "png", "gif", "bmp", "svg", "mp3", "mp4", "wav", "zip", "rar",
];

/// Returns true if the filename's final extension is an executable or script type.
pub fn is_dangerous_extension(filename: &str) -> bool {
    let base = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(filename);
    let ext = base
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    base.contains('.') && DANGEROUS_EXTENSIONS.contains(&ext.as_str())
}

/// Detects deceptive double extensions such as `invoice.pdf.exe` or `photo.jpg.lnk`.
pub fn has_double_extension(filename: &str) -> Option<String> {
    let base = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(filename);
    let parts: Vec<&str> = base.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let last = parts[parts.len() - 1].to_ascii_lowercase();
    let prev = parts[parts.len() - 2].to_ascii_lowercase();
    if DANGEROUS_EXTENSIONS.contains(&last.as_str())
        && DOCUMENT_OR_MEDIA_EXTENSIONS.contains(&prev.as_str())
    {
        return Some(format!(".{}.{}", prev, last));
    }
    None
}

/// Checks if an archive entry path contains path traversal (Zip-Slip) or absolute path components.
pub fn has_zip_slip_traversal(entry_name: &str) -> bool {
    let normalized = entry_name.replace('\\', "/");
    if normalized.starts_with('/') {
        return true;
    }
    // Windows drive letter prefix like C:/ or C:foo
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    for segment in normalized.split('/') {
        if segment == ".." {
            return true;
        }
    }
    false
}
