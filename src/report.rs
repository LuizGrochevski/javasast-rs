use crate::rules::{Finding, Severity};
use anyhow::Result;
use colored::*;

pub fn print_terminal(findings: &[Finding]) {
    if findings.is_empty() {
        println!("{}", "No findings — looks clean!".green());
        return;
    }

    for f in findings {
        let severity_str = match f.severity {
            Severity::Low => "LOW".yellow(),
            Severity::Medium => "MEDIUM".truecolor(255, 165, 0),
            Severity::High => "HIGH".red().bold(),
        };

        println!(
            "[{}] {}:{} — {} ({})\n    {}",
            severity_str, f.file, f.line, f.message, f.rule, f.snippet
        );
    }

    println!("\n{} findings total", findings.len());
}

pub fn to_json(findings: &[Finding]) -> Result<String> {
    Ok(serde_json::to_string_pretty(findings)?)
}

fn severity_label(s: &Severity) -> &'static str {
    match s {
        Severity::Low => "LOW",
        Severity::Medium => "MEDIUM",
        Severity::High => "HIGH",
    }
}

/// Renders findings as Markdown, grouped by severity (High first),
/// with a summary count table at the top.
pub fn to_markdown(findings: &[Finding], scanned_path: &str) -> String {
    let mut md = String::new();

    md.push_str("# Java SAST Report\n\n");
    md.push_str(&format!("**Scanned path:** `{}`\n\n", scanned_path));
    md.push_str(&format!("**Total findings:** {}\n\n", findings.len()));

    let count_of = |sev: &str| {
        findings
            .iter()
            .filter(|f| severity_label(&f.severity) == sev)
            .count()
    };

    md.push_str("| Severity | Count |\n|---|---|\n");
    for sev in ["HIGH", "MEDIUM", "LOW"] {
        md.push_str(&format!("| {} | {} |\n", sev, count_of(sev)));
    }
    md.push('\n');

    for sev in ["HIGH", "MEDIUM", "LOW"] {
        let group: Vec<&Finding> = findings
            .iter()
            .filter(|f| severity_label(&f.severity) == sev)
            .collect();

        if group.is_empty() {
            continue;
        }

        md.push_str(&format!("## {}\n\n", sev));
        for f in group {
            md.push_str(&format!(
                "- **{}:{}** — {} (`{}`)\n  ```java\n  {}\n  ```\n",
                f.file, f.line, f.message, f.rule, f.snippet
            ));
        }
        md.push('\n');
    }

    md
}

/// Renders findings as a SARIF 2.1.0 document — the standard format
/// consumed by GitHub Code Scanning, Semgrep, CodeQL, and most CI
/// security dashboards. Severity maps to SARIF's level: High -> error,
/// Medium -> warning, Low -> note.
pub fn to_sarif(findings: &[Finding]) -> Result<String> {
    use serde_json::json;
    use std::collections::BTreeSet;

    fn level_for(sev: &Severity) -> &'static str {
        match sev {
            Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }

    // Collect the unique set of rule IDs seen, so the SARIF "rules"
    // catalog only lists rules that actually produced a finding.
    let rule_ids: BTreeSet<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    let rules: Vec<_> = rule_ids
        .iter()
        .map(|id| {
            json!({
                "id": id,
                "shortDescription": { "text": id.replace('_', " ") }
            })
        })
        .collect();

    let results: Vec<_> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule,
                "level": level_for(&f.severity),
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": { "startLine": f.line }
                    }
                }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "javasast-rs",
                    "informationUri": "https://github.com/LuizGrochevski/javasast-rs",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    Ok(serde_json::to_string_pretty(&sarif)?)
}
