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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_concatenated_query() {
        let code = r#"ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + userInput + "'");"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn flags_create_statement_as_medium() {
        let code = "Statement stmt = conn.createStatement();";
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn does_not_flag_prepared_statement() {
        let code = r#"PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");"#;
        let findings = check("Test.java", code);
        assert!(findings.is_empty());
    }
}
