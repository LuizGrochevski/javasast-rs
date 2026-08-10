use crate::rules::Finding;
use anyhow::{Context, Result};
use std::collections::HashSet;

/// Fingerprints a finding by file + rule + snippet, deliberately leaving
/// out the line number. Line numbers shift every time someone edits
/// above the finding in the file — keying on them would make the
/// baseline "forget" a still-present finding just because an unrelated
/// line was added elsewhere, which defeats the point of a baseline.
fn fingerprint(f: &Finding) -> String {
    format!("{}\u{1}{}\u{1}{}", f.file, f.rule, f.snippet)
}

/// Writes the current findings' fingerprints to a baseline file (one
/// fingerprint per line). Meant to be run once when adopting the tool
/// on an existing codebase, to mark today's findings as "known".
pub fn save(findings: &[Finding], path: &str) -> Result<()> {
    let mut lines: Vec<String> = findings.iter().map(fingerprint).collect();
    lines.sort();
    lines.dedup();
    std::fs::write(path, lines.join("\n"))
        .with_context(|| format!("failed to write baseline file at {}", path))?;
    Ok(())
}

/// Loads a baseline file into a set of fingerprints for fast lookup.
pub fn load(path: &str) -> Result<HashSet<String>> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read baseline file at {}", path))?;
    Ok(content.lines().map(|l| l.to_string()).collect())
}

/// Splits findings into (new, known) based on whether their fingerprint
/// is present in the baseline set.
pub fn split_new(findings: Vec<Finding>, baseline: &HashSet<String>) -> (Vec<Finding>, usize) {
    let mut new_findings = Vec::new();
    let mut known_count = 0;

    for f in findings {
        if baseline.contains(&fingerprint(&f)) {
            known_count += 1;
        } else {
            new_findings.push(f);
        }
    }

    (new_findings, known_count)
}
