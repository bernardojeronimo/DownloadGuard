use crate::analyzers::common::{is_dangerous_extension, Finding, Severity};
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek};
use std::path::Path;
use zip::ZipArchive;

const MAX_XML_ENTRY_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOTAL_OFFICE_READ: usize = 24 * 1024 * 1024;

const VBA_AUTOEXEC_INDICATORS: &[&str] = &[
    "autoopen",
    "autoexec",
    "autoclose",
    "document_open",
    "document_close",
    "workbook_open",
    "workbook_activate",
    "auto_open",
    "shell",
    "wscript.shell",
    "powershell",
    "cmd.exe",
    "urldownloadtofile",
    "createobject",
    "msxml2.xmlhttp",
    "adodb.stream",
];

/// Analyzes OOXML Office documents (.docx, .xlsx, .pptx, .docm, .xlsm, .pptm) strictly in memory.
pub fn analyze_ooxml_bytes(bytes: &[u8]) -> Vec<Finding> {
    analyze_ooxml_reader(Cursor::new(bytes))
}

/// Streams an OOXML Office file directly via Seek without buffering the entire archive in RAM.
pub fn analyze_ooxml_file(path: &Path) -> Vec<Finding> {
    match File::open(path) {
        Ok(f) => analyze_ooxml_reader(BufReader::new(f)),
        Err(e) => vec![Finding::new(
            "office_corrupt_ooxml",
            Severity::Medium,
            "Unreadable Office document",
            format!("Could not open Office file: {}", e),
        )],
    }
}

fn analyze_ooxml_reader<R: Read + Seek>(reader: R) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut archive = match ZipArchive::new(reader) {
        Ok(a) => a,
        Err(e) => {
            findings.push(Finding::new(
                "office_corrupt_ooxml",
                Severity::Medium,
                "Malformed OOXML ZIP container",
                format!("Could not parse Office ZIP structure: {}", e),
            ));
            return findings;
        }
    };

    let mut total_read = 0usize;
    let mut xml_indices: Vec<usize> = Vec::new();

    // Pass 1: High-risk structural, macro, relationship, ActiveX, and embedded payload entries
    // (always inspected regardless of total document size or XML volume).
    for i in 0..archive.len() {
        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.name().replace('\\', "/");
        let lower_name = name.to_ascii_lowercase();

        // 1. VBA macro binary or data
        if lower_name.ends_with("vbaproject.bin") || lower_name.ends_with("vbadata.xml") {
            let buf = read_entry_capped(&mut entry, MAX_XML_ENTRY_BYTES);
            let text_lower = String::from_utf8_lossy(&buf).to_ascii_lowercase();
            let matched: Vec<&str> = VBA_AUTOEXEC_INDICATORS
                .iter()
                .copied()
                .filter(|kw| text_lower.contains(kw))
                .collect();

            if !matched.is_empty() {
                findings.push(Finding::new(
                    "office_vba_macro_suspicious",
                    Severity::Critical,
                    "Office VBA macro with auto-exec or shell indicators",
                    format!(
                        "Found '{}' containing suspicious symbols: {}",
                        name,
                        matched.join(", ")
                    ),
                ));
            } else {
                findings.push(Finding::new(
                    "office_vba_macro",
                    Severity::High,
                    "Office document contains VBA macro project",
                    format!("Found embedded macro container '{}'.", name),
                ));
            }
            continue;
        }

        // 2. Legacy Excel 4.0 XLM macrosheets
        if lower_name.contains("xl/macrosheets/") || lower_name.contains("xl/dialogsheets/") {
            findings.push(Finding::new(
                "office_xlm_macrosheet",
                Severity::High,
                "Excel 4.0 XLM macro sheet detected",
                format!("Found legacy XLM macro sheet '{}'.", name),
            ));
        }

        // 3. Embedded ActiveX or suspicious OLE packages
        if lower_name.contains("/activex/") {
            push_unique(
                &mut findings,
                Finding::new(
                    "office_activex_control",
                    Severity::Medium,
                    "Embedded ActiveX control in Office document",
                    format!("Found ActiveX entry '{}'.", name),
                ),
            );
        }
        if lower_name.contains("/embeddings/") && is_dangerous_extension(&lower_name) {
            findings.push(Finding::new(
                "office_embedded_executable",
                Severity::High,
                "Executable payload embedded in Office document",
                format!("Found dangerous embedded object '{}'.", name),
            ));
        }

        // 4. Relationships (.rels) — always inspect TargetMode="External"
        if lower_name.ends_with(".rels") {
            let buf = read_entry_capped(&mut entry, MAX_XML_ENTRY_BYTES);
            let content = String::from_utf8_lossy(&buf);
            check_rels_xml(&name, &content, &mut findings);
            continue;
        }

        // Queue content XML for bounded Pass 2
        if lower_name.ends_with(".xml")
            && (lower_name.contains("worksheets/")
                || lower_name.contains("sharedstrings.xml")
                || lower_name.contains("document.xml")
                || lower_name.contains("slides/")
                || lower_name.contains("charts/"))
        {
            xml_indices.push(i);
        }
    }

    // Pass 2: Content XML worksheets / documents / slides / sharedStrings (bounded by MAX_TOTAL_OFFICE_READ)
    for idx in xml_indices {
        if total_read >= MAX_TOTAL_OFFICE_READ {
            push_unique(
                &mut findings,
                Finding::new(
                    "office_xml_budget_reached",
                    Severity::Info,
                    "Large Office document XML inspection budget reached",
                    format!(
                        "Inspected up to {} MiB of Office XML content; all macros, relationships, ActiveX, and embedded objects were fully checked.",
                        MAX_TOTAL_OFFICE_READ / (1024 * 1024)
                    ),
                ),
            );
            break;
        }
        let Ok(mut entry) = archive.by_index(idx) else {
            continue;
        };
        let name = entry.name().replace('\\', "/");
        let buf = read_entry_capped(&mut entry, MAX_XML_ENTRY_BYTES);
        total_read += buf.len();
        let content = String::from_utf8_lossy(&buf);
        check_office_xml_payloads(&name, &content, &mut findings);
    }

    findings
}

/// Analyzes legacy OLE2 Compound File Binary (.doc, .xls, .ppt) headers/strings.
pub fn analyze_ole2_bytes(bytes: &[u8]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let sample = &bytes[..bytes.len().min(16 * 1024 * 1024)];
    let lossy = String::from_utf8_lossy(sample);
    let lower = lossy.to_ascii_lowercase();

    // Also inspect UTF-16LE ASCII-interleaved strings common in OLE directory entries
    let utf16_ascii: String = sample
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|c| {
            if c[1] == 0 && (0x20..=0x7e).contains(&c[0]) {
                Some(c[0] as char)
            } else {
                None
            }
        })
        .collect();
    let utf16_lower = utf16_ascii.to_ascii_lowercase();

    let has_vba = lower.contains("_vba_project")
        || utf16_lower.contains("_vba_project")
        || utf16_lower.contains("vba_project_cur")
        || lower.contains("vba\x00");

    if has_vba {
        let matched: Vec<&str> = VBA_AUTOEXEC_INDICATORS
            .iter()
            .copied()
            .filter(|kw| lower.contains(kw))
            .collect();
        if !matched.is_empty() {
            findings.push(Finding::new(
                "office_ole2_vba_suspicious",
                Severity::Critical,
                "Legacy Office OLE2 VBA macro with auto-exec/shell indicators",
                format!("Matched VBA indicators: {}", matched.join(", ")),
            ));
        } else {
            findings.push(Finding::new(
                "office_ole2_vba",
                Severity::High,
                "Legacy Office OLE2 document contains VBA macros",
                "Found _VBA_PROJECT stream inside OLE2 compound binary.",
            ));
        }
    }

    if lower.contains("equation native") || utf16_lower.contains("equation native") {
        findings.push(Finding::new(
            "office_ole2_equation_editor",
            Severity::Medium,
            "Legacy Equation Editor OLE object detected",
            "Contains Equation Native stream (commonly abused by CVE-2017-11882 exploits).",
        ));
    }

    if lower.contains("ddeauto") || lower.contains("=cmd|") {
        findings.push(Finding::new(
            "office_ole2_dde",
            Severity::High,
            "DDE command execution field in legacy Office document",
            "Detected DDEAUTO or =cmd| sequence inside OLE2 document.",
        ));
    }

    findings
}

fn read_entry_capped<R: Read>(reader: &mut R, cap: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = reader.take(cap as u64).read_to_end(&mut buf);
    buf
}

fn check_rels_xml(entry_name: &str, xml: &str, findings: &mut Vec<Finding>) {
    let lower = xml.to_ascii_lowercase();
    if !lower.contains("targetmode=\"external\"") && !lower.contains("targetmode='external'") {
        return;
    }

    let is_settings_or_template = lower_name_is_high_risk_rel(entry_name)
        || lower.contains("attachedtemplate")
        || lower.contains("oleobject")
        || lower.contains("/frame")
        || lower.contains("mhtml:")
        || lower.contains("file://")
        || lower.contains("smb://")
        || lower.contains("\\\\");

    if is_settings_or_template {
        push_unique(
            findings,
            Finding::new(
                "office_external_relationship",
                Severity::High,
                "External relationship / remote template injection risk",
                format!(
                    "Relationship file '{}' declares TargetMode=\"External\" in a template, settings, or OLE context.",
                    entry_name
                ),
            ),
        );
    }
}

fn lower_name_is_high_risk_rel(entry_name: &str) -> bool {
    let l = entry_name.to_ascii_lowercase();
    l.ends_with("settings.xml.rels")
        || l.ends_with("websettings.xml.rels")
        || l.ends_with("vmlDrawing.vml.rels".to_ascii_lowercase().as_str())
}

fn check_office_xml_payloads(entry_name: &str, xml: &str, findings: &mut Vec<Finding>) {
    let lower = xml.to_ascii_lowercase();
    let patterns = [
        ("=cmd|", "Spreadsheet/document formula executes cmd shell (=cmd|)"),
        ("cmd|'/c", "Command execution formula (cmd|'/C)"),
        ("cmd|\"/c", "Command execution formula (cmd|\"/C)"),
        ("=msexcel|", "DDE MSEXCEL formula execution"),
        ("ddeauto", "Automatic DDE execution field (DDEAUTO)"),
        ("<w:fldsimple w:instr=\"dde", "Word DDE field instruction"),
        ("=hyperlink(\"\\\\", "UNC path inside HYPERLINK formula"),
    ];

    for (pat, desc) in patterns {
        if lower.contains(pat) {
            push_unique(
                findings,
                Finding::new(
                    "office_dde_formula_injection",
                    Severity::High,
                    "Office DDE or command formula injection detected",
                    format!("{} in '{}'.", desc, entry_name),
                ),
            );
            break;
        }
    }
}

fn push_unique(findings: &mut Vec<Finding>, finding: Finding) {
    if !findings.iter().any(|f| f.code == finding.code) {
        findings.push(finding);
    }
}
