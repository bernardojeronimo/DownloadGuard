pub mod archive;
pub mod common;
pub mod executable;
pub mod office;
pub mod pdf;
pub mod scoring;
pub mod signature;
pub mod text;

use anyhow::Result;
use chrono::Utc;
use common::{
    has_double_extension, hash_file, read_motw_zone_identifier, sniff_magic, AnalysisReport,
    Finding, MagicKind, Severity, SignatureInfo, SignatureStatus,
};
use scoring::{build_summary, calculate_score};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

const SNIFF_BYTES: usize = 4096;
const MAX_PDF_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_GZIP_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_EXEC_OLE_READ_BYTES: usize = 4 * 1024 * 1024;
const MAX_TEXT_RAR_READ_BYTES: usize = 2 * 1024 * 1024;

const OOXML_EXTENSIONS: &[&str] = &[
    "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "dotm", "xltm", "potm", "dotx", "xltx",
    "potx",
];

fn read_prefix(path: &Path, cap: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    File::open(path)?.take(cap as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

fn zip_has_content_types(path: &Path) -> bool {
    let Ok(f) = File::open(path) else {
        return false;
    };
    let Ok(archive) = ZipArchive::new(BufReader::new(f)) else {
        return false;
    };
    let found = archive.file_names().any(|n| n == "[Content_Types].xml");
    found
}

/// Runs complete offline static analysis on a file with tight format-specific memory bounds.
pub fn analyze_file(path: &Path) -> Result<AnalysisReport> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let (sha256, sha512, file_size) = hash_file(path)?;
    let header = read_prefix(path, SNIFF_BYTES)?;
    let magic = sniff_magic(&header);

    let mut findings: Vec<Finding> = Vec::new();
    let mut signature_info: Option<SignatureInfo> = None;

    if let Some(motw) = read_motw_zone_identifier(path) {
        findings.push(Finding::new(
            "motw_provenance",
            Severity::Info,
            "Mark-of-the-Web provenance present",
            motw,
        ));
    }

    // Choose tight per-format byte buffer cap (streaming File readers for ZIP/OOXML/TAR need only 4 KiB header!)
    let text_bytes_cap = match magic {
        MagicKind::Unknown if is_text_or_script_ext(&ext) => MAX_TEXT_RAR_READ_BYTES,
        MagicKind::Rar4 | MagicKind::Rar5 | MagicKind::LnkShortcut => MAX_TEXT_RAR_READ_BYTES,
        MagicKind::Ole2 | MagicKind::PeExecutable => MAX_EXEC_OLE_READ_BYTES,
        _ => SNIFF_BYTES,
    };
    let text_sample = if text_bytes_cap <= header.len() || file_size <= header.len() as u64 {
        header.clone()
    } else {
        read_prefix(path, text_bytes_cap)?
    };
    findings.extend(text::analyze_text_and_mismatch(&ext, magic, &text_sample));

    let detected_type = match magic {
        MagicKind::Pdf => {
            let mut pdf_bytes = read_prefix(path, MAX_PDF_READ_BYTES)?;
            if file_size > MAX_PDF_READ_BYTES as u64 {
                // Append final 64 KiB tail if large PDF so trailing %%EOF payload checks still work
                if let Ok(mut f) = File::open(path) {
                    let tail_start = file_size.saturating_sub(64 * 1024);
                    if f.seek(SeekFrom::Start(tail_start)).is_ok() {
                        let _ = f.read_to_end(&mut pdf_bytes);
                    }
                }
            }
            findings.extend(pdf::analyze_pdf_bytes(&pdf_bytes));
            "PDF Document".to_string()
        }
        MagicKind::Zip => {
            if OOXML_EXTENSIONS.contains(&ext.as_str())
                || (ext != "zip" && !ext.is_empty() && zip_has_content_types(path))
            {
                findings.extend(office::analyze_ooxml_file(path));
                format!("Office OOXML (.{})", ext)
            } else {
                findings.extend(archive::analyze_zip_file(path));
                "ZIP Archive".to_string()
            }
        }
        MagicKind::Ole2 => {
            findings.extend(office::analyze_ole2_bytes(&text_sample));
            "Legacy Office OLE2".to_string()
        }
        MagicKind::Rar4 | MagicKind::Rar5 => {
            findings.extend(archive::analyze_rar_bytes(&text_sample));
            magic.label().to_string()
        }
        MagicKind::Gzip => {
            let gz_bytes = read_prefix(path, MAX_GZIP_READ_BYTES)?;
            findings.extend(archive::analyze_tar_or_gz_bytes(&gz_bytes, true));
            if ext == "tgz" || file_name.to_ascii_lowercase().ends_with(".tar.gz") {
                "TAR.GZ Archive".to_string()
            } else {
                "GZIP Archive".to_string()
            }
        }
        MagicKind::Tar => {
            findings.extend(archive::analyze_tar_file(path));
            "TAR Archive".to_string()
        }
        MagicKind::PeExecutable => {
            let is_pe_header = text_sample.len() >= 0x40
                && u32::from_le_bytes([
                    text_sample[0x3C],
                    text_sample[0x3D],
                    text_sample[0x3E],
                    text_sample[0x3F],
                ])
                .checked_add(4)
                .map(|end| {
                    let e = end as usize;
                    e <= text_sample.len() && &text_sample[e - 4..e] == b"PE\0\0"
                })
                .unwrap_or(false);
            if is_pe_header
                || matches!(ext.as_str(), "exe" | "dll" | "scr" | "sys" | "cpl" | "ocx")
            {
                let (pe_findings, sig) = executable::analyze_pe_bytes(path, &file_name, &text_sample);
                findings.extend(pe_findings);
                signature_info = Some(sig);
            }
            "Windows PE Executable".to_string()
        }
        MagicKind::LnkShortcut => {
            findings.extend(executable::analyze_lnk_bytes(&text_sample));
            "Windows Shortcut (.lnk)".to_string()
        }
        MagicKind::ElfExecutable | MagicKind::MachO => {
            if let Some(dext) = has_double_extension(&file_name) {
                findings.push(Finding::new(
                    "exec_double_extension",
                    Severity::High,
                    "Executable uses deceptive double extension",
                    format!("Filename '{}' uses '{}'.", file_name, dext),
                ));
            }
            magic.label().to_string()
        }
        MagicKind::Unknown => match ext.as_str() {
            "tar" => {
                findings.extend(archive::analyze_tar_file(path));
                "TAR Archive".to_string()
            }
            "rar" => {
                findings.extend(archive::analyze_rar_bytes(&text_sample));
                "RAR Archive".to_string()
            }
            "lnk" => {
                findings.extend(executable::analyze_lnk_bytes(&text_sample));
                "Windows Shortcut (.lnk)".to_string()
            }
            "pdf" => {
                let pdf_bytes = read_prefix(path, MAX_PDF_READ_BYTES)?;
                findings.extend(pdf::analyze_pdf_bytes(&pdf_bytes));
                "PDF (malformed header)".to_string()
            }
            _ => {
                if let Some(dext) = has_double_extension(&file_name) {
                    findings.push(Finding::new(
                        "double_extension",
                        Severity::High,
                        "File uses deceptive double extension",
                        format!("Filename '{}' uses '{}'.", file_name, dext),
                    ));
                }
                if ext.is_empty() {
                    "Generic File".to_string()
                } else {
                    format!(".{} File", ext.to_ascii_uppercase())
                }
            }
        },
    };

    if signature_info.is_none() {
        signature_info = Some(SignatureInfo {
            status: SignatureStatus::NotApplicable,
            signer: None,
            detail: "Authenticode signature check applies to PE binaries.".to_string(),
        });
    }

    let (risk_score, verdict) = calculate_score(&findings);
    let summary = build_summary(verdict, &findings);

    Ok(AnalysisReport {
        file_path: path.to_string_lossy().to_string(),
        file_name,
        file_size,
        sha256,
        sha512,
        detected_type,
        verdict,
        risk_score,
        summary,
        signature_info,
        findings,
        scanned_at: Utc::now(),
    })
}

fn is_text_or_script_ext(ext: &str) -> bool {
    matches!(
        ext,
        "txt"
            | "csv"
            | "tsv"
            | "md"
            | "rs"
            | "py"
            | "js"
            | "ts"
            | "jsx"
            | "tsx"
            | "c"
            | "cpp"
            | "h"
            | "hpp"
            | "java"
            | "go"
            | "json"
            | "xml"
            | "yaml"
            | "yml"
            | "toml"
            | "ini"
            | "cfg"
            | "log"
            | "html"
            | "htm"
            | "css"
            | "svg"
            | "ps1"
            | "psm1"
            | "bat"
            | "cmd"
            | "vbs"
            | "vbe"
            | "jse"
            | "hta"
            | "wsf"
            | "wsh"
            | "sh"
    )
}

/// Collects regular files inside `dir` (skipping symlinks and temporary/quarantined artifacts)
/// up to `max_files` for Availability/DoS safety. Returns `(files, truncated)`.
pub fn collect_folder_files(
    dir: &Path,
    recursive: bool,
    max_files: usize,
) -> Result<(Vec<PathBuf>, bool)> {
    if !dir.is_dir() {
        anyhow::bail!("Target path '{}' is not a directory.", dir.display());
    }

    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    let mut truncated = false;

    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                if recursive {
                    stack.push(path);
                }
                continue;
            }
            if !ft.is_file() || crate::watcher::is_temp_or_ignored(&path) {
                continue;
            }
            if files.len() >= max_files {
                truncated = true;
                return Ok((files, truncated));
            }
            files.push(path);
        }
    }

    files.sort();
    Ok((files, truncated))
}
