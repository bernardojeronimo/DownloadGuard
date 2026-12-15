use crate::analyzers::common::{is_dangerous_extension, Finding, Severity};
use flate2::read::{DeflateDecoder, ZlibDecoder};
use std::borrow::Cow;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const PDF_DIRECT_READ_CAP: usize = 16 * 1024 * 1024;
const PDF_STREAMING_MAX_BYTES: u64 = 512 * 1024 * 1024;
const PDF_CHUNK_SIZE: usize = 2 * 1024 * 1024;
const PDF_CHUNK_OVERLAP: usize = 64 * 1024;
const MAX_PDF_READ_BYTES: usize = 50 * 1024 * 1024;
const MAX_STREAM_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOTAL_DECOMPRESSED: usize = 16 * 1024 * 1024;

const DANGEROUS_HEX_NAMES: &[&str] = &[
    "/javascript",
    "/js",
    "/launch",
    "/richmedia",
    "/xfa",
    "/embeddedfile",
    "/gotor",
    "/gotoe",
    "/openaction",
    "/aa",
    "/flatedecode",
    "/objstm",
    "/submitform",
    "/importdata",
];

/// Analyzes a PDF file on disk, using overlapping chunked streaming for large PDF books.
pub fn analyze_pdf_file(path: &Path, file_size: u64) -> Vec<Finding> {
    if file_size <= PDF_DIRECT_READ_CAP as u64 {
        let Ok(mut f) = File::open(path) else {
            return Vec::new();
        };
        let mut bytes = Vec::with_capacity((file_size as usize).min(64 * 1024));
        if f.by_ref().take(PDF_DIRECT_READ_CAP as u64).read_to_end(&mut bytes).is_err() {
            return Vec::new();
        }
        return analyze_pdf_bytes(&bytes);
    }

    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let total_file_len = usize::try_from(file_size).unwrap_or(usize::MAX);
    let mut findings = Vec::new();
    let mut total_decompressed = 0usize;
    let mut carry: Vec<u8> = Vec::new();
    let mut read_buf = vec![0u8; PDF_CHUNK_SIZE];
    let mut offset: u64 = 0;

    while offset < file_size && offset < PDF_STREAMING_MAX_BYTES {
        let to_read = (PDF_STREAMING_MAX_BYTES - offset).min(PDF_CHUNK_SIZE as u64) as usize;
        let n = match f.read(&mut read_buf[..to_read]) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        offset += n as u64;

        let chunk_slice = if carry.is_empty() {
            std::mem::take(&mut carry);
            Vec::new()
        } else {
            let mut combined = Vec::with_capacity(carry.len() + n);
            combined.extend_from_slice(&carry);
            combined.extend_from_slice(&read_buf[..n]);
            combined
        };

        let active: &[u8] = if chunk_slice.is_empty() {
            &read_buf[..n]
        } else {
            &chunk_slice
        };

        inspect_pdf_slice(active, total_file_len, &mut total_decompressed, &mut findings);

        let keep = active.len().min(PDF_CHUNK_OVERLAP);
        carry.clear();
        carry.extend_from_slice(&active[active.len() - keep..]);
    }

    if file_size > PDF_STREAMING_MAX_BYTES {
        push_unique(
            &mut findings,
            Finding::new(
                "pdf_size_capped",
                Severity::Info,
                "Very large PDF capped for static inspection",
                format!(
                    "PDF is {} bytes; streamed first {} MiB plus EOF tail.",
                    file_size,
                    PDF_STREAMING_MAX_BYTES / (1024 * 1024)
                ),
            ),
        );
    }

    let tail_start = file_size.saturating_sub(PDF_CHUNK_OVERLAP as u64);
    if f.seek(SeekFrom::Start(tail_start)).is_ok() {
        let mut tail = Vec::new();
        if f.take(PDF_CHUNK_OVERLAP as u64).read_to_end(&mut tail).is_ok() {
            inspect_pdf_eof_tail(&tail, &mut findings);
        }
    }

    findings
}

/// Analyzes PDF raw structure, hex-obfuscated names, bounded FlateDecode streams, and trailing EOF payloads.
pub fn analyze_pdf_bytes(bytes: &[u8]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let slice = if bytes.len() > MAX_PDF_READ_BYTES {
        push_unique(
            &mut findings,
            Finding::new(
                "pdf_size_capped",
                Severity::Info,
                "Large PDF truncated for static inspection",
                format!(
                    "PDF is {} bytes; inspected first {} MiB.",
                    bytes.len(),
                    MAX_PDF_READ_BYTES / (1024 * 1024)
                ),
            ),
        );
        &bytes[..MAX_PDF_READ_BYTES]
    } else {
        bytes
    };

    let mut total_decompressed = 0usize;
    inspect_pdf_slice(slice, bytes.len(), &mut total_decompressed, &mut findings);
    inspect_pdf_eof_tail(bytes, &mut findings);
    findings
}

fn is_media_or_font_stream(dict_lower: &str) -> bool {
    if dict_lower.contains("/objstm")
        || dict_lower.contains("/embeddedfile")
        || dict_lower.contains("/javascript")
        || dict_lower.contains("/js")
        || dict_lower.contains("/xfa")
        || dict_lower.contains("/richmedia")
    {
        return false;
    }

    dict_lower.contains("/subtype /image")
        || dict_lower.contains("/subtype/image")
        || dict_lower.contains("/dctdecode")
        || dict_lower.contains("/jpxdecode")
        || dict_lower.contains("/jbig2decode")
        || dict_lower.contains("/ccittfaxdecode")
        || dict_lower.contains("/fontfile")
        || dict_lower.contains("/fontfile2")
        || dict_lower.contains("/fontfile3")
}

fn inspect_pdf_slice(
    slice: &[u8],
    total_file_len: usize,
    total_decompressed: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let raw_text = String::from_utf8_lossy(slice);
    let (decoded_raw, hex_obfuscations) = decode_pdf_hex_names(&raw_text);
    if !hex_obfuscations.is_empty() {
        push_unique(
            findings,
            Finding::new(
                "pdf_hex_obfuscated_keyword",
                Severity::High,
                "Hex-obfuscated PDF keyword detected",
                format!(
                    "PDF uses #XX hex escapes in suspicious names: {}",
                    hex_obfuscations.join(", ")
                ),
            ),
        );
    }

    // Inspect outer PDF tokens
    inspect_pdf_tokens(&decoded_raw, findings, "document body");

    // Check PDF encryption & digital signature ByteRange integrity
    inspect_pdf_encryption_and_signatures(&decoded_raw, total_file_len, findings);

    // Extract & safely decompress FlateDecode structural streams (skipping embedded images/fonts)
    for (dict_slice, stream_bytes) in extract_streams(slice) {
        let dict_str = String::from_utf8_lossy(dict_slice);
        let (decoded_dict, dict_hex) = decode_pdf_hex_names(&dict_str);
        if !dict_hex.is_empty() {
            push_unique(
                findings,
                Finding::new(
                    "pdf_hex_obfuscated_keyword",
                    Severity::High,
                    "Hex-obfuscated PDF stream dictionary keyword",
                    format!(
                        "Stream dictionary uses #XX hex escapes: {}",
                        dict_hex.join(", ")
                    ),
                ),
            );
        }

        let dict_lower = decoded_dict.to_ascii_lowercase();
        let is_flate = dict_lower.contains("/flatedecode") || dict_lower.contains("/fl ");

        if !is_flate || is_media_or_font_stream(&dict_lower) {
            continue;
        }

        let remaining_budget = MAX_TOTAL_DECOMPRESSED.saturating_sub(*total_decompressed);
        if remaining_budget == 0 {
            push_unique(
                findings,
                Finding::new(
                    "pdf_decompression_budget_reached",
                    Severity::Info,
                    "Large PDF decompression budget reached",
                    format!(
                        "Stopped decompressing additional non-media streams after reaching {} MiB inspection budget; raw PDF keywords continue to be scanned.",
                        MAX_TOTAL_DECOMPRESSED / (1024 * 1024)
                    ),
                ),
            );
            break;
        }

        match bounded_flate_decompress(stream_bytes, MAX_STREAM_BYTES, remaining_budget) {
            DecompressOutcome::Ok(out) => {
                // Check suspicious expansion ratio (> 150x for outputs > 512 KiB)
                if out.len() > 512 * 1024
                    && out.len() > stream_bytes.len().max(1).saturating_mul(150)
                {
                    push_unique(
                        findings,
                        Finding::new(
                            "pdf_flate_bomb",
                            Severity::High,
                            "Abnormal FlateDecode compression ratio (decompression bomb risk)",
                            format!(
                                "Stream expanded from {} bytes to {} bytes (>150x ratio).",
                                stream_bytes.len(),
                                out.len()
                            ),
                        ),
                    );
                    break;
                }
                *total_decompressed += out.len();
                let decompressed_text = String::from_utf8_lossy(&out);
                let (decoded_stream, stream_hex) = decode_pdf_hex_names(&decompressed_text);
                if !stream_hex.is_empty() {
                    push_unique(
                        findings,
                        Finding::new(
                            "pdf_hex_obfuscated_keyword",
                            Severity::High,
                            "Hex-obfuscated keyword inside compressed stream",
                            format!(
                                "Compressed stream uses #XX hex escapes: {}",
                                stream_hex.join(", ")
                            ),
                        ),
                    );
                }
                inspect_pdf_tokens(&decoded_stream, findings, "compressed FlateDecode stream");
            }
            DecompressOutcome::StreamLimitExceeded => {
                push_unique(
                    findings,
                    Finding::new(
                        "pdf_flate_bomb",
                        Severity::High,
                        "PDF FlateDecode stream exceeded safe decompression cap",
                        format!(
                            "Aborted decompression after hitting {} MiB per-stream safety limit (possible flate bomb).",
                            MAX_STREAM_BYTES / (1024 * 1024)
                        ),
                    ),
                );
                break;
            }
            DecompressOutcome::TotalBudgetReached => {
                push_unique(
                    findings,
                    Finding::new(
                        "pdf_decompression_budget_reached",
                        Severity::Info,
                        "Large PDF decompression budget reached",
                        format!(
                            "Stopped decompressing additional non-media streams after reaching {} MiB inspection budget.",
                            MAX_TOTAL_DECOMPRESSED / (1024 * 1024)
                        ),
                    ),
                );
                break;
            }
            DecompressOutcome::NotCompressedOrInvalid => {}
        }
    }
}

fn inspect_pdf_eof_tail(bytes: &[u8], findings: &mut Vec<Finding>) {
    // Check trailing bytes after final %%EOF
    if let Some(eof_pos) = rfind_bytes(bytes, b"%%EOF") {
        let trailing = &bytes[eof_pos + 5..];
        let trimmed = trim_trailing_bytes(trailing);
        if !trimmed.is_empty() {
            let starts_exec = trimmed.starts_with(b"MZ")
                || trimmed.starts_with(b"PK\x03\x04")
                || trimmed.starts_with(b"\x7FELF")
                || trimmed.starts_with(b"#!")
                || trimmed
                    .get(..32)
                    .map(|h| String::from_utf8_lossy(h).to_ascii_lowercase().contains("<script"))
                    .unwrap_or(false);

            if starts_exec {
                push_unique(
                    findings,
                    Finding::new(
                        "pdf_trailing_executable_payload",
                        Severity::Critical,
                        "Executable or archive payload appended after %%EOF",
                        format!(
                            "Found {} non-whitespace bytes with executable/archive signature after final %%EOF.",
                            trimmed.len()
                        ),
                    ),
                );
            } else if trimmed.len() > 64 {
                push_unique(
                    findings,
                    Finding::new(
                        "pdf_trailing_data_after_eof",
                        Severity::High,
                        "Suspicious trailing payload after %%EOF",
                        format!(
                            "Found {} bytes of unexpected data appended after final %%EOF marker.",
                            trimmed.len()
                        ),
                    ),
                );
            }
        }
    }
}

enum DecompressOutcome {
    Ok(Vec<u8>),
    StreamLimitExceeded,
    TotalBudgetReached,
    NotCompressedOrInvalid,
}

fn bounded_flate_decompress(
    data: &[u8],
    per_stream_cap: usize,
    remaining_total_cap: usize,
) -> DecompressOutcome {
    if remaining_total_cap == 0 {
        return DecompressOutcome::TotalBudgetReached;
    }
    let cap = per_stream_cap.min(remaining_total_cap);
    let exceeded_outcome = || {
        if cap < per_stream_cap {
            DecompressOutcome::TotalBudgetReached
        } else {
            DecompressOutcome::StreamLimitExceeded
        }
    };

    // Trim leading/trailing whitespace around raw zlib stream if present
    let trimmed = trim_leading_ws(data);
    let mut out = Vec::new();
    let mut decoder = ZlibDecoder::new(trimmed).take((cap + 1) as u64);
    if decoder.read_to_end(&mut out).is_ok() && !out.is_empty() {
        if out.len() > cap {
            return exceeded_outcome();
        }
        return DecompressOutcome::Ok(out);
    }

    // Fallback to raw deflate
    out.clear();
    let mut raw_decoder = DeflateDecoder::new(trimmed).take((cap + 1) as u64);
    if raw_decoder.read_to_end(&mut out).is_ok() && !out.is_empty() {
        if out.len() > cap {
            return exceeded_outcome();
        }
        return DecompressOutcome::Ok(out);
    }

    DecompressOutcome::NotCompressedOrInvalid
}

fn trim_leading_ws(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|&c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(b.len());
    &b[start..]
}

fn trim_trailing_bytes(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|&c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n' | 0))
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|&c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n' | 0))
        .map(|i| i + 1)
        .unwrap_or(start);
    if start >= end {
        &[]
    } else {
        &b[start..end]
    }
}

fn rfind_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

/// Extracts `(preceding_dict_slice, stream_payload_slice)` pairs without loading extra memory.
fn extract_streams(bytes: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut results = Vec::new();
    let mut pos = 0;
    while let Some(rel) = find_subslice(&bytes[pos..], b"stream") {
        let kw_idx = pos + rel;
        // Ensure `stream` is not part of `endstream` or another identifier
        let prev_ok = kw_idx == 0 || !bytes[kw_idx - 1].is_ascii_alphanumeric();
        let after_kw = kw_idx + 6;
        if !prev_ok || after_kw >= bytes.len() {
            pos = after_kw;
            continue;
        }

        // PDF spec: `stream` must be followed by \r\n, \n, or \r
        let stream_start = if bytes[after_kw..].starts_with(b"\r\n") {
            after_kw + 2
        } else if bytes[after_kw] == b'\n' || bytes[after_kw] == b'\r' {
            after_kw + 1
        } else {
            pos = after_kw;
            continue;
        };

        if let Some(end_rel) = find_subslice(&bytes[stream_start..], b"endstream") {
            let stream_end = stream_start + end_rel;
            let dict_start = kw_idx.saturating_sub(2048);
            results.push((&bytes[dict_start..kw_idx], &bytes[stream_start..stream_end]));
            pos = stream_end + 9;
        } else {
            break;
        }
    }
    results
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decodes PDF `/Name#XX` hex escapes and returns `(decoded_text, obfuscated_dangerous_names)`.
/// Fast-paths cleanly without allocating when `#` does not appear in `input`.
pub fn decode_pdf_hex_names(input: &str) -> (Cow<'_, str>, Vec<String>) {
    if !input.as_bytes().contains(&b'#') {
        return (Cow::Borrowed(input), Vec::new());
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut obfuscated = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'/' {
            let mut decoded_name = String::from("/");
            let mut had_hex = false;
            i += 1;
            while i < bytes.len() {
                let b = bytes[i];
                if is_pdf_delimiter_or_ws(b) {
                    break;
                }
                if b == b'#' && i + 2 < bytes.len() {
                    if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                        let ch = (h << 4) | l;
                        decoded_name.push(ch as char);
                        had_hex = true;
                        i += 3;
                        continue;
                    }
                }
                decoded_name.push(b as char);
                i += 1;
            }
            if had_hex {
                let lower = decoded_name.to_ascii_lowercase();
                if DANGEROUS_HEX_NAMES.iter().any(|&kw| lower == kw)
                    && !obfuscated.contains(&decoded_name)
                {
                    obfuscated.push(decoded_name.clone());
                }
            }
            out.push_str(&decoded_name);
        } else {
            let ch = input[i..].chars().next().unwrap_or(bytes[i] as char);
            out.push(ch);
            i += ch.len_utf8().max(1);
        }
    }

    (Cow::Owned(out), obfuscated)
}

fn is_pdf_delimiter_or_ws(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | 0x0C
            | 0x00
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
    )
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct SimplePdfRule {
    tokens: &'static [&'static str],
    code: &'static str,
    severity: Severity,
    title: &'static str,
    detail: &'static str,
}

const SIMPLE_PDF_RULES: &[SimplePdfRule] = &[
    SimplePdfRule {
        tokens: &["/JavaScript", "/JS"],
        code: "pdf_javascript",
        severity: Severity::High,
        title: "Embedded PDF JavaScript detected",
        detail: "Found /JavaScript or /JS action",
    },
    SimplePdfRule {
        tokens: &["/Launch"],
        code: "pdf_launch_action",
        severity: Severity::Critical,
        title: "PDF /Launch command execution action",
        detail: "Found /Launch action capable of executing external programs",
    },
    SimplePdfRule {
        tokens: &["/RichMedia"],
        code: "pdf_rich_media",
        severity: Severity::Medium,
        title: "PDF RichMedia annotation",
        detail: "Found /RichMedia content",
    },
    SimplePdfRule {
        tokens: &["/XFA"],
        code: "pdf_xfa",
        severity: Severity::Medium,
        title: "PDF XFA dynamic form payload",
        detail: "Found /XFA form dictionary",
    },
];

fn inspect_pdf_tokens(text: &str, findings: &mut Vec<Finding>, location: &str) {
    // Declarative rules via iterator/closure pipeline
    SIMPLE_PDF_RULES
        .iter()
        .filter(|rule| rule.tokens.iter().any(|&tok| contains_pdf_name(text, tok)))
        .for_each(|rule| {
            push_unique(
                findings,
                Finding::new(
                    rule.code,
                    rule.severity,
                    rule.title,
                    format!("{} in {}.", rule.detail, location),
                ),
            );
        });

    // /EmbeddedFile (severity escalates if filename has dangerous extension)
    if contains_pdf_name(text, "/EmbeddedFile") {
        let dangerous = extract_pdf_filenames(text)
            .into_iter()
            .find(|fname| is_dangerous_extension(fname));
        let (sev, detail) = match dangerous {
            Some(fname) => (
                Severity::High,
                format!("PDF embeds a potentially dangerous file '{}' in {}.", fname, location),
            ),
            None => (
                Severity::Medium,
                format!("PDF contains an embedded file stream in {}.", location),
            ),
        };
        push_unique(
            findings,
            Finding::new("pdf_embedded_file", sev, "PDF contains embedded file attachment", detail),
        );
    }

    // 6. /GoToR and /GoToE (check for SMB / UNC NTLM leak paths)
    for kw in ["/GoToR", "/GoToE"] {
        for idx in find_pdf_name_positions(text, kw) {
            let window_end = (idx + 512).min(text.len());
            let snippet = &text[idx..window_end];
            let lower = snippet.to_ascii_lowercase();
            if lower.contains("\\\\")
                || lower.contains("smb://")
                || lower.contains("file:////")
                || lower.contains("\\\\\\")
                || has_unc_in_pdf_string(snippet)
            {
                push_unique(
                    findings,
                    Finding::new(
                        "pdf_gotor_ntlm_leak",
                        Severity::High,
                        "Remote PDF GoToR/GoToE points to UNC/SMB share (NTLM leak risk)",
                        format!(
                            "Found {} referencing a remote UNC/SMB path in {}.",
                            kw, location
                        ),
                    ),
                );
            } else {
                push_unique(
                    findings,
                    Finding::new(
                        "pdf_remote_goto",
                        Severity::Medium,
                        "PDF external GoToR/GoToE action",
                        format!("Found {} action targeting an external document in {}.", kw, location),
                    ),
                );
            }
        }
    }

    // 7. /URI — ONLY flag dangerous schemes (smb://, file://, UNC \\, javascript:, ms-msdt:, search-ms:).
    // Standard http:// and https:// URIs MUST produce zero findings.
    for idx in find_pdf_name_positions(text, "/URI") {
        let after = &text[idx + 4..];
        if let Some(uri_val) = extract_next_pdf_paren_string(after) {
            let lower = uri_val.trim().to_ascii_lowercase();
            let is_risky = lower.starts_with("smb:")
                || lower.starts_with("file:")
                || lower.starts_with("\\\\")
                || lower.starts_with("javascript:")
                || lower.starts_with("vbscript:")
                || lower.starts_with("ms-msdt:")
                || lower.starts_with("search-ms:");
            if is_risky {
                push_unique(
                    findings,
                    Finding::new(
                        "pdf_suspicious_uri",
                        Severity::High,
                        "Suspicious URI scheme in PDF action",
                        format!("Found risky /URI target '{}' in {}.", uri_val, location),
                    ),
                );
            }
        }
    }

    // 8. /OpenAction — ZERO false positives for benign /S/GoTo or page destination arrays `[...]`
    for idx in find_pdf_name_positions(text, "/OpenAction") {
        let after = text[idx + "/OpenAction".len()..].trim_start();
        if after.starts_with('[') {
            // Internal page destination array [1 0 R /XYZ ...] -> benign
            continue;
        }
        if after.starts_with("<<") {
            let dict = extract_balanced_pdf_dict(after);
            let is_benign_goto = contains_pdf_name(dict, "/GoTo")
                && !contains_pdf_name(dict, "/JavaScript")
                && !contains_pdf_name(dict, "/JS")
                && !contains_pdf_name(dict, "/Launch")
                && !contains_pdf_name(dict, "/GoToR")
                && !contains_pdf_name(dict, "/GoToE")
                && !contains_pdf_name(dict, "/SubmitForm")
                && !contains_pdf_name(dict, "/ImportData");
            if is_benign_goto {
                continue;
            }
            if contains_pdf_name(dict, "/SubmitForm") || contains_pdf_name(dict, "/ImportData") {
                push_unique(
                    findings,
                    Finding::new(
                        "pdf_openaction_suspicious",
                        Severity::High,
                        "Automatic /OpenAction form submission or import",
                        format!("Found /OpenAction with form/data action in {}.", location),
                    ),
                );
            }
        }
    }

    // Note: /AcroForm alone (e.g. Adobe InDesign empty /AcroForm <</Fields[]>>) is intentionally
    // NOT flagged to preserve zero false positives.
}

fn contains_pdf_name(text: &str, name: &str) -> bool {
    !find_pdf_name_positions(text, name).is_empty()
}

fn find_pdf_name_positions(text: &str, name: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let name_bytes = name.as_bytes();
    let mut start = 0;
    while let Some(rel) = text[start..].find(name) {
        let idx = start + rel;
        let end = idx + name_bytes.len();
        let next_ok = end >= bytes.len() || is_pdf_delimiter_or_ws(bytes[end]);
        if next_ok {
            out.push(idx);
        }
        start = idx + 1;
    }
    out
}

fn extract_balanced_pdf_dict(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'<' {
            depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'>' && bytes[i + 1] == b'>' {
            depth -= 1;
            i += 2;
            if depth <= 0 {
                return &s[..i];
            }
            continue;
        }
        i += 1;
    }
    &s[..s.len().min(512)]
}

fn extract_next_pdf_paren_string(s: &str) -> Option<String> {
    let trimmed = s.trim_start();
    if !trimmed.starts_with('(') {
        return None;
    }
    let mut out = String::new();
    let mut chars = trimmed[1..].chars().peekable();
    let mut depth = 1usize;
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                if next == '\\' {
                    out.push('\\');
                } else {
                    out.push(next);
                }
                continue;
            }
        }
        if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(out);
            }
        }
        out.push(c);
        if out.len() > 2048 {
            break;
        }
    }
    None
}

fn has_unc_in_pdf_string(snippet: &str) -> bool {
    let mut rest = snippet;
    while let Some(p) = rest.find('(') {
        if let Some(val) = extract_next_pdf_paren_string(&rest[p..]) {
            if val.starts_with("\\\\") || val.starts_with("//") {
                return true;
            }
        }
        rest = &rest[p + 1..];
    }
    false
}

fn extract_pdf_filenames(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for tag in ["/UF", "/F"] {
        for idx in find_pdf_name_positions(text, tag) {
            if let Some(val) = extract_next_pdf_paren_string(&text[idx + tag.len()..]) {
                if !val.is_empty() {
                    names.push(val);
                }
            }
        }
    }
    names
}

fn push_unique(findings: &mut Vec<Finding>, finding: Finding) {
    if !findings.iter().any(|f| f.code == finding.code) {
        findings.push(finding);
    }
}

/// Checks PDF /Encrypt dictionaries (weak RC4 vs AES) and /ByteRange signature gaps (Shadow Attack).
fn inspect_pdf_encryption_and_signatures(
    decoded_text: &str,
    total_len: usize,
    findings: &mut Vec<Finding>,
) {
    if contains_pdf_name(decoded_text, "/Encrypt") {
        let mut weak_rc4 = false;
        for idx in find_pdf_name_positions(decoded_text, "/Encrypt") {
            let snippet_end = (idx + 256).min(decoded_text.len());
            let snippet = &decoded_text[idx..snippet_end];
            if snippet.contains("/V 1")
                || snippet.contains("/V 2")
                || snippet.contains("/R 2")
                || snippet.contains("/R 3")
            {
                weak_rc4 = true;
                break;
            }
        }
        if weak_rc4 {
            push_unique(
                findings,
                Finding::new(
                    "pdf_weak_encryption",
                    Severity::Low,
                    "PDF uses legacy weak RC4 encryption",
                    "Document /Encrypt dictionary uses legacy RC4 (/V 1 or /V 2), which is cryptographically weak and limits static inspection.",
                ),
            );
        } else {
            push_unique(
                findings,
                Finding::new(
                    "pdf_encrypted_document",
                    Severity::Info,
                    "PDF document is encrypted",
                    "Contains /Encrypt dictionary; encrypted object streams cannot be inspected statically without credentials.",
                ),
            );
        }
    }

    // Check PDF signature /ByteRange coverage (Shadow Attack detection)
    for idx in find_pdf_name_positions(decoded_text, "/ByteRange") {
        let after = &decoded_text[idx + "/ByteRange".len()..];
        if let Some((covered_end, gap)) = extract_byterange_gap(after, total_len) {
            push_unique(
                findings,
                Finding::new(
                    "pdf_signature_byterange_gap",
                    Severity::High,
                    "Unsigned data appended outside PDF signature ByteRange",
                    format!(
                        "Cryptographic signature ByteRange ends at byte {}, leaving {} unsigned trailing bytes (PDF Shadow Attack risk).",
                        covered_end, gap
                    ),
                ),
            );
        }
    }
}

fn extract_byterange_gap(after: &str, total_len: usize) -> Option<(usize, usize)> {
    let rest = after.trim_start().strip_prefix('[')?;
    let end_bracket = rest.find(']')?;
    let nums: Vec<usize> = rest[..end_bracket]
        .split_whitespace()
        .filter_map(|t| t.parse::<usize>().ok())
        .collect();
    if nums.len() != 4 {
        return None;
    }
    let covered_end = nums[2].saturating_add(nums[3]);
    let gap = total_len.checked_sub(covered_end)?;
    (gap > 64).then_some((covered_end, gap))
}
