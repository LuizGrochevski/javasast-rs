use regex::Regex;
use super::{Finding, Severity};

/// Flags lines that call Statement.execute*/createQuery with a string built
/// via concatenation (+) instead of a parameterized query. This is a
/// heuristic: it can't see across multiple lines building up a query, so
/// results should be spot-checked, not treated as exhaustive.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let exec_call = Regex::new(r#"\.(executeQuery|executeUpdate|execute)\s*\([^)]*\+"#).unwrap();
    let create_stmt = Regex::new(r"\bcreateStatement\s*\(").unwrap();

    let mut findings = Vec::new();

    for (i, line) in content.lines().enumerate() {
        if exec_call.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "sql_injection".into(),
                severity: Severity::High,
                message: "Possible SQL injection: query built with string concatenation instead of a parameterized query (use PreparedStatement)".into(),
                snippet: line.trim().to_string(),
            });
        } else if create_stmt.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "sql_injection".into(),
                severity: Severity::Medium,
                message: "Statement.createStatement() found — verify the query isn't built with untrusted input; prefer PreparedStatement".into(),
                snippet: line.trim().to_string(),
            });
        }
    }

    findings
}
