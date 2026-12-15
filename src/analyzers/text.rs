use crate::analyzers::common::{Finding, MagicKind, Severity};

fn contains_eicar_bytes(bytes: &[u8]) -> bool {
    const PREFIX: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
    const SUFFIX: &[u8] = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    if bytes.len() < PREFIX.len() + SUFFIX.len() {
        return false;
    }
    bytes
        .windows(SUFFIX.len())
        .enumerate()
        .any(|(idx, w)| w == SUFFIX && bytes[..idx].ends_with(PREFIX))
}

const TEXT_LIKE_EXTENSIONS: &[&str] = &[
    "txt", "csv", "tsv", "md", "rs", "py", "js", "ts", "jsx", "tsx", "c", "cpp", "h", "hpp",
    "java", "go", "json", "xml", "yaml", "yml", "toml", "ini", "cfg", "log", "html", "htm", "css",
    "svg", "pdf", "jpg", "jpeg", "png", "gif", "bmp", "docx", "xlsx", "pptx",
];

const BIDI_CHECK_EXTENSIONS: &[&str] = &[
    "txt", "rs", "py", "js", "ts", "jsx", "tsx", "c", "cpp", "cc", "h", "hpp", "java", "go",
    "cs", "rb", "php", "sh", "ps1", "bat", "cmd", "md", "csv", "json", "xml", "yaml", "yml",
    "toml", "html", "htm", "svg",
];

const SCRIPT_EXTENSIONS: &[&str] = &[
    "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "wsf", "wsh", "sh", "py",
];

/// Checks for magic-byte mismatches (e.g. PE MZ disguised as notes.txt), EICAR, Trojan Source Bidi,
/// CSV formula injection, SVG <script>, and malicious script patterns.
pub fn analyze_text_and_mismatch(
    ext: &str,
    magic: MagicKind,
    bytes: &[u8],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lower_ext = ext.to_ascii_lowercase();

    // 1. Magic-byte mismatch: executable binary disguised under a document/text/image extension
    if magic.is_executable_binary() && TEXT_LIKE_EXTENSIONS.contains(&lower_ext.as_str()) {
        findings.push(Finding::new(
            "magic_byte_mismatch",
            Severity::Critical,
            "Executable binary disguised as benign file extension",
            format!(
                "File has '.{}' extension but magic bytes identify it as '{}'.",
                lower_ext,
                magic.label()
            ),
        ));
    }

    // 2. EICAR standard AV test string (zero-allocation byte check)
    let sample = &bytes[..bytes.len().min(8 * 1024 * 1024)];
    if contains_eicar_bytes(sample) {
        findings.push(Finding::new(
            "eicar_test_file",
            Severity::Critical,
            "EICAR standard antivirus test signature detected",
            "File contains the standard EICAR test string.",
        ));
    }

    let check_bidi = BIDI_CHECK_EXTENSIONS.contains(&lower_ext.as_str());
    let check_csv = lower_ext == "csv" || lower_ext == "tsv";
    let check_script = SCRIPT_EXTENSIONS.contains(&lower_ext.as_str());
    let head_snippet = &sample[..sample.len().min(512)];
    let maybe_svg_header = lower_ext == "svg"
        || head_snippet
            .windows(4)
            .any(|w| w.eq_ignore_ascii_case(b"<svg"));

    // Fast exit for binary/non-text formats (e.g. .exe, .bin, .zip, .pdf)
    if !check_bidi && !check_csv && !check_script && !maybe_svg_header {
        return findings;
    }

    let text = String::from_utf8_lossy(sample);

    // 3. Unicode Bidirectional Override (Trojan Source)
    if check_bidi {
        if let Some((offset, ch)) = find_bidi_override(&text) {
            findings.push(Finding::new(
                "unicode_bidi_trojan_source",
                Severity::High,
                "Unicode bidirectional override character (Trojan Source risk)",
                format!(
                    "Found Unicode Bidi control U+{:04X} at byte offset {}, which can disguise code/filename direction.",
                    ch as u32, offset
                ),
            ));
        }
    }

    // 4. CSV / TSV formula injection (zero-allocation fast path on clean cells)
    if check_csv {
        if let Some(cell_preview) = detect_csv_formula_injection(&text) {
            findings.push(Finding::new(
                "csv_formula_injection",
                Severity::High,
                "CSV/Spreadsheet formula injection detected",
                format!(
                    "Cell starts with dangerous spreadsheet formula/command trigger: '{}'",
                    cell_preview
                ),
            ));
        }
    }

    // 5. SVG active script / XSS / event handler check (only lowercase if actually SVG or script)
    if maybe_svg_header || check_script {
        let text_lower = text.to_ascii_lowercase();
        let looks_like_svg = lower_ext == "svg"
            || text_lower.trim_start().starts_with("<svg")
            || (text_lower.contains("<svg") && text_lower.contains("xmlns"));
        if looks_like_svg {
            if let Some(reason) = detect_svg_active_content(&text_lower) {
                findings.push(Finding::new(
                    "svg_active_script",
                    Severity::High,
                    "Active script or event handler inside SVG",
                    reason,
                ));
            }
        }

        // 6. Script heuristics (.ps1, .bat, .vbs, .js, .hta, .sh, .py)
        if check_script {
            analyze_script_heuristics(&lower_ext, &text_lower, &mut findings);
        }
    }

    findings
}

fn find_bidi_override(text: &str) -> Option<(usize, char)> {
    for (idx, ch) in text.char_indices() {
        let code = ch as u32;
        let is_bidi = matches!(
            code,
            0x202A..=0x202E | 0x2066..=0x2069 | 0x061C
        );
        if is_bidi {
            return Some((idx, ch));
        }
    }
    None
}

fn detect_csv_formula_injection(text: &str) -> Option<String> {
    const TRIGGERS: &[&[u8]] = &[
        b"=cmd|",
        b"+cmd|",
        b"-cmd|",
        b"@cmd|",
        b"=hyperlink(",
        b"=webservice(",
        b"=msexcel|",
        b"=importxml(",
        b"=importdata(",
        b"|'/c",
        b"|\"/c",
    ];

    for line in text.lines() {
        for raw_cell in line.split([',', '\t', ';']) {
            let trimmed = raw_cell.trim().trim_start_matches('"').trim_start();
            let tb = trimmed.as_bytes();
            if tb.is_empty() {
                continue;
            }
            // Zero-allocation fast path: skip cells unless they start with a formula symbol or contain "=cmd|"
            let starts_formula = matches!(tb[0], b'=' | b'+' | b'-' | b'@' | b'|');
            if !starts_formula && !tb.windows(5).any(|w| w.eq_ignore_ascii_case(b"=cmd|")) {
                continue;
            }
            let prefix_hit = TRIGGERS.iter().any(|t| {
                tb.len() >= t.len() && tb[..t.len()].eq_ignore_ascii_case(t)
            });
            if prefix_hit || tb.windows(5).any(|w| w.eq_ignore_ascii_case(b"=cmd|")) {
                return Some(trimmed.chars().take(60).collect());
            }
        }
    }
    None
}

fn detect_svg_active_content(lower: &str) -> Option<String> {
    if lower.contains("<script") {
        return Some("SVG contains an embedded <script> element.".to_string());
    }
    if lower.contains("javascript:") {
        return Some("SVG contains a javascript: URI payload.".to_string());
    }
    if lower.contains("<foreignobject") {
        return Some("SVG contains <foreignObject> capable of embedding HTML/script.".to_string());
    }
    for handler in ["onload=", "onerror=", "onclick=", "onmouseover=", "onfocus="] {
        if lower.contains(handler) {
            return Some(format!("SVG contains inline DOM event handler '{}'.", handler));
        }
    }
    None
}

fn analyze_script_heuristics(ext: &str, lower: &str, findings: &mut Vec<Finding>) {
    let indicators = [
        ("-encodedcommand", "PowerShell -EncodedCommand obfuscation"),
        ("-enc ", "PowerShell -enc base64 command"),
        ("frombase64string", "Base64 payload decoding (FromBase64String)"),
        ("invoke-expression", "Dynamic PowerShell Invoke-Expression"),
        ("downloadstring(", "Remote script download via DownloadString"),
        ("certutil -urlcache", "Living-off-the-land certutil download"),
        ("mshta http", "Remote HTA execution via mshta"),
        ("regsvr32 /s /u /i:http", "Squiblydoo regsvr32 remote scriptlet"),
        ("bitsadmin /transfer", "Background download via bitsadmin"),
        ("/dev/tcp/", "Bash reverse shell /dev/tcp redirection"),
        ("wscript.shell", "WScript.Shell command execution"),
    ];

    let mut hits = Vec::new();
    for (pat, desc) in indicators {
        if lower.contains(pat) {
            hits.push(desc);
        }
    }

    if hits.len() >= 2 {
        findings.push(Finding::new(
            "script_malicious_combo",
            Severity::Critical,
            format!("Multiple malicious indicators in .{} script", ext),
            hits.join("; "),
        ));
    } else if hits.len() == 1 {
        findings.push(Finding::new(
            "script_suspicious_indicator",
            Severity::High,
            format!("Suspicious execution pattern in .{} script", ext),
            hits[0],
        ));
    }
}
