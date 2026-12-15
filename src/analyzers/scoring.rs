use crate::analyzers::common::{Finding, Severity, Verdict};

/// Maps severity weights to a 0..=100 risk score and overall verdict using an iterator fold.
pub fn calculate_score(findings: &[Finding]) -> (u8, Verdict) {
    let (total, has_critical, has_high) =
        findings
            .iter()
            .fold((0u32, false, false), |(acc, crit, high), f| {
                let weight = match f.severity {
                    Severity::Info => 0,
                    Severity::Low => 10,
                    Severity::Medium => 25,
                    Severity::High => 45,
                    Severity::Critical => 75,
                };
                (
                    acc.saturating_add(weight),
                    crit || f.severity == Severity::Critical,
                    high || f.severity == Severity::High,
                )
            });

    let score = total.min(100) as u8;
    let verdict = match (has_critical || score >= 65, has_high || score >= 20) {
        (true, _) => Verdict::Malicious,
        (false, true) => Verdict::Suspicious,
        (false, false) => Verdict::Clean,
    };

    (score, verdict)
}

/// Generates a concise, human-readable summary string for toasts and table rows.
pub fn build_summary(verdict: Verdict, findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "No static threats or suspicious structures detected.".to_string();
    }

    let mut actionable: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .collect();
    if actionable.is_empty() {
        return format!("{} informational note(s); file appears clean.", findings.len());
    }

    actionable.sort_by_key(|a| std::cmp::Reverse(a.severity));
    let top_titles: Vec<&str> = actionable.iter().take(2).map(|f| f.title.as_str()).collect();
    let extra = actionable.len().saturating_sub(2);
    if extra > 0 {
        format!("{}: {} (+{} more)", verdict.as_str(), top_titles.join("; "), extra)
    } else {
        format!("{}: {}", verdict.as_str(), top_titles.join("; "))
    }
}
