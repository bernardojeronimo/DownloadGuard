use crate::analyzers::common::{
    has_double_extension, shannon_entropy, Finding, Severity, SignatureInfo,
};
use crate::analyzers::signature::inspect_pe_signature;
use std::path::Path;

const SUSPICIOUS_PE_STRINGS: &[&str] = &[
    "virtualallocex",
    "writeprocessmemory",
    "createremotethread",
    "ntunmapviewofsection",
    "urldownloadtofile",
    "setwindowshookex",
    "shellexecute",
    "winexec",
];

const PACKER_SECTION_NAMES: &[&str] = &[
    "upx0", "upx1", "upx2", ".themida", ".vmp0", ".vmp1", ".aspack", ".adata",
];

/// Analyzes PE executables (.exe, .dll, .scr, .sys) for packing, entropy, suspicious APIs,
/// double extensions, and Authenticode certificate/signature integrity.
pub fn analyze_pe_bytes(
    path: &Path,
    file_name: &str,
    bytes: &[u8],
) -> (Vec<Finding>, SignatureInfo) {
    let mut findings = Vec::new();

    if let Some(dext) = has_double_extension(file_name) {
        findings.push(Finding::new(
            "pe_double_extension",
            Severity::High,
            "Executable uses deceptive double extension",
            format!("Filename '{}' masquerades with '{}'.", file_name, dext),
        ));
    }

    // Entropy check on payload (excluding zeros / padding)
    let sample = &bytes[..bytes.len().min(8 * 1024 * 1024)];
    let entropy = shannon_entropy(sample);
    if entropy > 7.2 && sample.len() > 2048 {
        findings.push(Finding::new(
            "pe_high_entropy",
            Severity::Medium,
            "High-entropy executable (packed or encrypted payload)",
            format!(
                "Overall Shannon entropy is {:.2} bits/byte (> 7.2), typical of packed or obfuscated binaries.",
                entropy
            ),
        ));
    }

    let matched_packers: Vec<&str> = PACKER_SECTION_NAMES
        .iter()
        .copied()
        .filter(|p| contains_ascii_ci(sample, p.as_bytes()))
        .collect();
    if !matched_packers.is_empty() {
        findings.push(Finding::new(
            "pe_packer_section",
            Severity::Medium,
            "Packer section marker detected in executable",
            format!("Detected packer markers: {}", matched_packers.join(", ")),
        ));
    }

    let matched_apis: Vec<&str> = SUSPICIOUS_PE_STRINGS
        .iter()
        .copied()
        .filter(|api| contains_ascii_ci(sample, api.as_bytes()))
        .collect();
    if matched_apis.len() >= 3 {
        findings.push(Finding::new(
            "pe_suspicious_api_imports",
            Severity::High,
            "Process injection / downloader API strings in executable",
            format!("Matched APIs: {}", matched_apis.join(", ")),
        ));
    }

    let sig_info = inspect_pe_signature(path, bytes, &mut findings);
    (findings, sig_info)
}

/// Zero-allocation case-insensitive ASCII substring search with a 2-byte prefilter.
fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.len() < 2 || haystack.len() < needle_lower.len() {
        return false;
    }
    let b0 = needle_lower[0];
    let b0_upper = b0.to_ascii_uppercase();
    let b1 = needle_lower[1];
    let b1_upper = b1.to_ascii_uppercase();
    let limit = haystack.len() - needle_lower.len();
    let mut i = 0;
    while i <= limit {
        let c0 = haystack[i];
        if (c0 == b0 || c0 == b0_upper)
            && (haystack[i + 1] == b1 || haystack[i + 1] == b1_upper)
            && haystack[i..i + needle_lower.len()].eq_ignore_ascii_case(needle_lower)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Analyzes Windows `.lnk` shortcuts for embedded shell commands, scripts, or UNC NTLM leaks.
pub fn analyze_lnk_bytes(bytes: &[u8]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let sample = &bytes[..bytes.len().min(1024 * 1024)];
    let ascii_lower = String::from_utf8_lossy(sample).to_ascii_lowercase();
    let utf16_lower: String = sample
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|c| {
            if c[1] == 0 && (0x20..=0x7e).contains(&c[0]) {
                Some((c[0] as char).to_ascii_lowercase())
            } else {
                None
            }
        })
        .collect();

    let combined = format!("{}\n{}", ascii_lower, utf16_lower);
    let triggers = [
        ("powershell", "PowerShell command invocation inside shortcut"),
        ("cmd.exe", "cmd.exe invocation inside shortcut"),
        ("mshta", "mshta.exe HTML application execution"),
        ("wscript", "WScript execution inside shortcut"),
        ("cscript", "CScript execution inside shortcut"),
        ("-enc", "Encoded PowerShell argument in shortcut"),
        ("\\\\", "Remote UNC/SMB path in shortcut (NTLM leak / remote payload risk)"),
        ("http://", "HTTP URL referenced inside shortcut"),
        ("https://", "HTTPS URL referenced inside shortcut"),
    ];

    let mut matched = Vec::new();
    for (pat, desc) in triggers {
        if combined.contains(pat) {
            matched.push(desc);
        }
    }

    if !matched.is_empty() {
        findings.push(Finding::new(
            "lnk_suspicious_command",
            Severity::High,
            "Windows shortcut (.lnk) contains suspicious command or remote target",
            matched.join("; "),
        ));
    }

    findings
}
