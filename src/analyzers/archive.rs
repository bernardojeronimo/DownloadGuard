use crate::analyzers::common::{
    has_double_extension, has_zip_slip_traversal, is_dangerous_extension, Finding, Severity,
};
use flate2::read::GzDecoder;
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek};
use std::path::Path;
use tar::Archive;
use zip::ZipArchive;

const MAX_ARCHIVE_ENTRIES: usize = 5000;
const MAX_GZIP_READ_BYTES: usize = 32 * 1024 * 1024;
const MAX_ZIP_UNCOMPRESSED_ENTRY: u64 = 100 * 1024 * 1024;
const MAX_ZIP_TOTAL_UNCOMPRESSED: u64 = 500 * 1024 * 1024;

/// Inspects a ZIP archive from a byte slice strictly in memory.
pub fn analyze_zip_bytes(bytes: &[u8]) -> Vec<Finding> {
    analyze_zip_reader(Cursor::new(bytes))
}

/// Inspects a ZIP archive directly from disk via `Seek` (reads Central Directory without buffering the full file).
pub fn analyze_zip_file(path: &Path) -> Vec<Finding> {
    match File::open(path) {
        Ok(f) => analyze_zip_reader(BufReader::new(f)),
        Err(e) => vec![Finding::new(
            "archive_corrupt_zip",
            Severity::Medium,
            "Unreadable ZIP archive",
            format!("Could not open ZIP file: {}", e),
        )],
    }
}

fn analyze_zip_reader<R: Read + Seek>(reader: R) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut archive = match ZipArchive::new(reader) {
        Ok(a) => a,
        Err(e) => {
            findings.push(Finding::new(
                "archive_corrupt_zip",
                Severity::Medium,
                "Malformed or unreadable ZIP archive",
                format!("ZipArchive parser error: {}", e),
            ));
            return findings;
        }
    };

    if archive.len() > MAX_ARCHIVE_ENTRIES {
        findings.push(Finding::new(
            "archive_bomb_entry_count",
            Severity::High,
            "Excessive entry count in ZIP archive (potential zip bomb)",
            format!("Archive declares {} entries (limit {}).", archive.len(), MAX_ARCHIVE_ENTRIES),
        ));
    }

    let mut total_uncompressed: u64 = 0;
    let count = archive.len().min(MAX_ARCHIVE_ENTRIES);
    for i in 0..count {
        let entry = match archive.by_index_raw(i) {
            Ok(e) => e,
            Err(e) => {
                // zip crate returns UnsupportedArchive("Password required") or similar on encrypted entries
                let msg = e.to_string().to_ascii_lowercase();
                if msg.contains("encrypt") || msg.contains("password") {
                    push_unique(
                        &mut findings,
                        Finding::new(
                            "archive_encrypted_entries",
                            Severity::Low,
                            "Archive contains encrypted entries",
                            "Encrypted ZIP entries cannot be content-scanned locally.",
                        ),
                    );
                }
                continue;
            }
        };

        let name = entry.name().to_string();
        let compressed = entry.compressed_size();
        let uncompressed = entry.size();
        total_uncompressed = total_uncompressed.saturating_add(uncompressed);

        inspect_entry_name(&name, &mut findings);

        if entry.encrypted() {
            push_unique(
                &mut findings,
                Finding::new(
                    "archive_encrypted_entries",
                    Severity::Low,
                    "Archive contains encrypted entries",
                    format!("Entry '{}' is password-protected/encrypted.", name),
                ),
            );
        }

        if (uncompressed > MAX_ZIP_UNCOMPRESSED_ENTRY && uncompressed > compressed.max(1).saturating_mul(100))
            || total_uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED
        {
            push_unique(
                &mut findings,
                Finding::new(
                    "archive_bomb",
                    Severity::High,
                    "ZIP compression bomb characteristics detected",
                    format!(
                        "Entry '{}' claims {} bytes uncompressed (compressed {} bytes; cumulative {} bytes).",
                        name, uncompressed, compressed, total_uncompressed
                    ),
                ),
            );
        }
    }

    findings
}

/// Inspects an uncompressed TAR archive directly from a file stream (zero full-file RAM buffer).
pub fn analyze_tar_file(path: &Path) -> Vec<Finding> {
    match File::open(path) {
        Ok(f) => analyze_tar_reader(BufReader::new(f)),
        Err(e) => vec![Finding::new(
            "archive_corrupt_tar",
            Severity::Medium,
            "Unreadable TAR archive",
            format!("Could not open TAR file: {}", e),
        )],
    }
}

/// Inspects TAR or TAR.GZ/TGZ/GZ streams strictly in memory with bounded decompression.
pub fn analyze_tar_or_gz_bytes(bytes: &[u8], is_gzip: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut tar_data_owned: Vec<u8> = Vec::new();

    let tar_slice: &[u8] = if is_gzip {
        let mut decoder = GzDecoder::new(Cursor::new(bytes)).take((MAX_GZIP_READ_BYTES + 1) as u64);
        if let Err(e) = decoder.read_to_end(&mut tar_data_owned) {
            findings.push(Finding::new(
                "archive_corrupt_gzip",
                Severity::Medium,
                "Malformed GZIP stream",
                format!("Gzip decompression failed: {}", e),
            ));
            return findings;
        }
        if tar_data_owned.len() > MAX_GZIP_READ_BYTES {
            findings.push(Finding::new(
                "archive_gzip_bomb",
                Severity::High,
                "GZIP stream exceeded safe decompression limit (gzip bomb risk)",
                format!(
                    "Aborted GZIP decompression after {} MiB safety threshold.",
                    MAX_GZIP_READ_BYTES / (1024 * 1024)
                ),
            ));
            return findings;
        }
        &tar_data_owned
    } else {
        bytes
    };

    // If gzip payload is a single file rather than a tar archive, check for tar magic or return cleanly
    let looks_like_tar = tar_slice.len() > 262 && &tar_slice[257..262] == b"ustar";
    if is_gzip && !looks_like_tar {
        // Also inspect inner header magic in case a single executable was gzipped
        if tar_slice.starts_with(b"MZ") || tar_slice.starts_with(b"\x7FELF") {
            findings.push(Finding::new(
                "archive_contains_executable",
                Severity::Medium,
                "GZIP archive wraps an executable binary",
                "Decompressed GZIP payload begins with PE/ELF executable magic bytes.",
            ));
        }
        return findings;
    }

    analyze_tar_reader(Cursor::new(tar_slice))
}

fn analyze_tar_reader<R: Read>(reader: R) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut archive = Archive::new(reader);
    let entries = match archive.entries() {
        Ok(e) => e,
        Err(e) => {
            findings.push(Finding::new(
                "archive_corrupt_tar",
                Severity::Medium,
                "Malformed TAR archive headers",
                format!("TAR read error: {}", e),
            ));
            return findings;
        }
    };

    for (idx, entry_res) in entries.enumerate() {
        if idx >= MAX_ARCHIVE_ENTRIES {
            push_unique(
                &mut findings,
                Finding::new(
                    "archive_bomb_entry_count",
                    Severity::High,
                    "Excessive entry count in TAR archive",
                    format!("Exceeded {} entries inspection cap.", MAX_ARCHIVE_ENTRIES),
                ),
            );
            break;
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path_lossy = entry
            .path_bytes()
            .as_ref()
            .iter()
            .map(|&b| b as char)
            .collect::<String>();
        inspect_entry_name(&path_lossy, &mut findings);

        if let Ok(Some(link_name)) = entry.link_name() {
            let link_str = link_name.to_string_lossy();
            if has_zip_slip_traversal(&link_str) {
                push_unique(
                    &mut findings,
                    Finding::new(
                        "archive_symlink_traversal",
                        Severity::Critical,
                        "TAR symlink/hardlink path traversal detected",
                        format!("Entry '{}' links outside target root to '{}'.", path_lossy, link_str),
                    ),
                );
            }
        }
    }

    findings
}

/// Pure-Rust RAR4 (`Rar!\x1A\x07\x00`) and RAR5 (`Rar!\x1A\x07\x01\x00`) header parser.
/// Never extracts anything to disk and requires no external DLL.
pub fn analyze_rar_bytes(bytes: &[u8]) -> Vec<Finding> {
    let mut findings = Vec::new();
    if bytes.starts_with(b"Rar!\x1A\x07\x01\x00") {
        parse_rar5_headers(bytes, &mut findings);
    } else if bytes.starts_with(b"Rar!\x1A\x07\x00") {
        parse_rar4_headers(bytes, &mut findings);
    } else {
        findings.push(Finding::new(
            "archive_corrupt_rar",
            Severity::Medium,
            "Invalid RAR archive header",
            "File has .rar extension without valid RAR4 or RAR5 signature.",
        ));
    }
    findings
}

fn parse_rar4_headers(bytes: &[u8], findings: &mut Vec<Finding>) {
    let mut pos = 7usize; // past RAR4 7-byte signature
    let mut entries = 0usize;

    while pos + 7 <= bytes.len() && entries < MAX_ARCHIVE_ENTRIES {
        let head_type = bytes[pos + 2];
        let head_flags = u16::from_le_bytes([bytes[pos + 3], bytes[pos + 4]]);
        let head_size = u16::from_le_bytes([bytes[pos + 5], bytes[pos + 6]]) as usize;

        if head_size < 7 || pos + head_size > bytes.len() {
            break;
        }

        // Archive header (0x73) with encrypted headers flag (0x0080)
        if head_type == 0x73 && (head_flags & 0x0080) != 0 {
            push_unique(
                findings,
                Finding::new(
                    "archive_encrypted_headers",
                    Severity::Low,
                    "RAR4 archive uses encrypted headers",
                    "Archive metadata is encrypted; file names cannot be inspected without password.",
                ),
            );
            break;
        }

        let add_size: usize = if (head_flags & 0x8000) != 0 && pos + 11 <= bytes.len() {
            u32::from_le_bytes([bytes[pos + 7], bytes[pos + 8], bytes[pos + 9], bytes[pos + 10]])
                as usize
        } else {
            0
        };

        // File header block (0x74)
        if head_type == 0x74 && head_size >= 32 {
            entries += 1;
            if (head_flags & 0x0004) != 0 {
                push_unique(
                    findings,
                    Finding::new(
                        "archive_encrypted_entries",
                        Severity::Low,
                        "RAR4 archive contains encrypted entries",
                        "At least one file entry is password-encrypted.",
                    ),
                );
            }
            let name_size = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
            let name_start = pos + 32;
            if name_start + name_size <= pos + head_size && name_size > 0 {
                let raw_name = &bytes[name_start..name_start + name_size];
                // RAR4 may append UTF-16/encoded suffix after NUL if LHD_UNICODE flag (0x0200)
                let ascii_part = raw_name.split(|&b| b == 0).next().unwrap_or(raw_name);
                let name = String::from_utf8_lossy(ascii_part).to_string();
                inspect_entry_name(&name, findings);
            }
        }

        let step = head_size.saturating_add(add_size);
        if step == 0 {
            break;
        }
        pos = pos.saturating_add(step);
    }
}

fn parse_rar5_headers(bytes: &[u8], findings: &mut Vec<Finding>) {
    let mut pos = 8usize; // past RAR5 8-byte signature
    let mut entries = 0usize;

    while pos + 4 < bytes.len() && entries < MAX_ARCHIVE_ENTRIES {
        // CRC32 (4 bytes)
        let crc_pos = pos;
        let mut cur = crc_pos + 4;
        let Some((header_size, len1)) = read_vint(&bytes[cur..]) else {
            break;
        };
        cur += len1;
        let header_end = cur.saturating_add(header_size as usize);
        if header_end > bytes.len() || header_size == 0 {
            break;
        }

        let Some((header_type, len2)) = read_vint(&bytes[cur..header_end]) else {
            break;
        };
        cur += len2;
        let Some((header_flags, len3)) = read_vint(&bytes[cur..header_end]) else {
            break;
        };
        cur += len3;

        let extra_size = if (header_flags & 0x0001) != 0 {
            let Some((es, l)) = read_vint(&bytes[cur..header_end]) else {
                break;
            };
            cur += l;
            es
        } else {
            0
        };

        let data_size = if (header_flags & 0x0002) != 0 {
            let Some((ds, l)) = read_vint(&bytes[cur..header_end]) else {
                break;
            };
            cur += l;
            ds
        } else {
            0
        };

        // Block type 4 = Encryption header
        if header_type == 4 {
            push_unique(
                findings,
                Finding::new(
                    "archive_encrypted_headers",
                    Severity::Low,
                    "RAR5 archive uses encrypted headers",
                    "Archive metadata is encrypted; entries cannot be listed without password.",
                ),
            );
            break;
        }

        // Block type 2 = File header
        if header_type == 2 {
            entries += 1;
            let _ = extra_size;
            if let Some(name) = parse_rar5_file_name(&bytes[cur..header_end]) {
                inspect_entry_name(&name, findings);
            }
        }

        // Block type 5 = End of archive
        if header_type == 5 {
            break;
        }

        pos = header_end.saturating_add(data_size as usize);
    }
}

fn take_vint(cursor: &mut &[u8]) -> Option<u64> {
    let (val, len) = read_vint(cursor)?;
    *cursor = &cursor[len..];
    Some(val)
}

fn parse_rar5_file_name(mut slice: &[u8]) -> Option<String> {
    let file_flags = take_vint(&mut slice)?;
    let _unpacked_size = take_vint(&mut slice)?;
    let _attrs = take_vint(&mut slice)?;
    if (file_flags & 0x0002) != 0 {
        slice = slice.get(4..)?;
    }
    if (file_flags & 0x0004) != 0 {
        slice = slice.get(4..)?;
    }
    let _comp_info = take_vint(&mut slice)?;
    let _host_os = take_vint(&mut slice)?;
    let name_len = take_vint(&mut slice)? as usize;
    let name_bytes = slice.get(..name_len)?;
    Some(String::from_utf8_lossy(name_bytes).to_string())
}

fn read_vint(data: &[u8]) -> Option<(u64, usize)> {
    let mut val: u64 = 0;
    let mut shift = 0u32;
    for (idx, &b) in data.iter().take(10).enumerate() {
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
        shift += 7;
    }
    None
}

fn inspect_entry_name(name: &str, findings: &mut Vec<Finding>) {
    if has_zip_slip_traversal(name) {
        push_unique(
            findings,
            Finding::new(
                "archive_zip_slip",
                Severity::Critical,
                "Zip-Slip path traversal entry inside archive",
                format!(
                    "Archive entry '{}' escapes destination directory via path traversal or absolute path.",
                    name
                ),
            ),
        );
    }

    if let Some(double_ext) = has_double_extension(name) {
        push_unique(
            findings,
            Finding::new(
                "archive_double_extension",
                Severity::High,
                "Deceptive double extension inside archive",
                format!(
                    "Archive contains '{}' using misleading double extension '{}'.",
                    name, double_ext
                ),
            ),
        );
    }

    if is_dangerous_extension(name) {
        push_unique(
            findings,
            Finding::new(
                "archive_contains_executable",
                Severity::Medium,
                "Archive contains executable or script file",
                format!("Archive contains potentially risky file '{}'.", name),
            ),
        );
    }
}

fn push_unique(findings: &mut Vec<Finding>, finding: Finding) {
    if !findings.iter().any(|f| f.code == finding.code) {
        findings.push(finding);
    }
}
