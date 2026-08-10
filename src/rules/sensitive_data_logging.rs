use super::{Finding, Severity};
use regex::Regex;

/// Flags logging/print calls whose arguments mention a security-sensitive
/// variable name (password, token, secret, apiKey, credential, ssn,
/// credit card, cvv). Logs are typically far less protected than the
/// application itself — shipped to aggregators, written to disk, or
/// shown on a console — so leaking secrets into them is a real exposure
/// even when the app's own security controls are otherwise solid.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let log_call = Regex::new(
        r"(?i)\b(log(ger)?\.(info|debug|warn|error|trace)|System\.(out|err)\.print(ln)?)\s*\(",
    )
    .unwrap();
    let sensitive_name = Regex::new(
        r"(?i)\b(password|passwd|token|secret|api[_-]?key|credential|ssn|credit[_-]?card|cvv)\b",
    )
    .unwrap();

    let mut findings = Vec::new();

    for (i, line) in content.lines().enumerate() {
        if log_call.is_match(line) && sensitive_name.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "sensitive_data_logging".into(),
                severity: Severity::Medium,
                message: "Possible sensitive data (password/token/secret/etc) being logged or printed — logs are usually less protected than the application itself and can leak credentials via aggregators, files, or consoles".into(),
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
    fn flags_password_in_log() {
        let code =
            r#"log.info("Login attempt for user " + username + " with password " + password);"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_token_in_println() {
        let code = r#"System.out.println("token=" + token);"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn does_not_flag_generic_log() {
        let code = r#"log.info("User " + username + " logged in successfully");"#;
        let findings = check("Test.java", code);
        assert!(findings.is_empty());
    }
}
