use regex::Regex;
use super::{Finding, Severity};

/// Flags File/Paths construction where the path looks like it's built from
/// concatenated/untrusted input (contains a '+'). Heuristic and line-based:
/// it can't trace where the concatenated value actually comes from, so
/// treat matches as candidates for manual review (OWASP path traversal / A01).
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let new_file = Regex::new(r"new\s+File\s*\([^)]*\+").unwrap();
    let paths_get = Regex::new(r"Paths\.get\s*\([^)]*\+").unwrap();

    let mut findings = Vec::new();

    for (i, line) in content.lines().enumerate() {
        if new_file.is_match(line) || paths_get.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "path_traversal".into(),
                severity: Severity::Medium,
                message: "File/path built with string concatenation — if any part comes from user input, this may allow path traversal (../). Validate/normalize and check against an allowlist".into(),
                snippet: line.trim().to_string(),
            });
        }
    }

    findings
}
