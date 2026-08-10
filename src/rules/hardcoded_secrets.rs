use super::{Finding, Severity};
use regex::Regex;

/// Flags string-literal assignments to common secret-shaped variable names
/// (password, secret, apiKey, token) and a couple of well-known key formats
/// (AWS access keys). Heuristic and text-based — flags candidates for
/// manual review, not a guaranteed leak.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let assign_pattern = Regex::new(
        r#"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?key|token)\s*=\s*"[^"]{4,}""#,
    )
    .unwrap();
    let aws_key = Regex::new(r"AKIA[0-9A-Z]{16}").unwrap();

    let mut findings = Vec::new();

    for (i, line) in content.lines().enumerate() {
        if assign_pattern.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "hardcoded_secret".into(),
                severity: Severity::High,
                message: "Possible hardcoded secret/credential — move to environment variables or a secrets manager".into(),
                snippet: line.trim().to_string(),
            });
        } else if aws_key.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "hardcoded_secret".into(),
                severity: Severity::High,
                message: "Possible hardcoded AWS access key".into(),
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
    fn flags_hardcoded_password() {
        let code = r#"private String password = "SuperSecret123";"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn flags_aws_key() {
        let code = "String key = \"AKIAABCDEFGHIJKLMNOP\";";
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn does_not_flag_env_var_usage() {
        let code = r#"String password = System.getenv("DB_PASSWORD");"#;
        let findings = check("Test.java", code);
        assert!(findings.is_empty());
    }
}
