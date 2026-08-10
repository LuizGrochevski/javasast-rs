use super::{Finding, Severity};
use regex::Regex;

/// Flags HTTP requests whose target URL looks like it's built from
/// untrusted input: `new URL(...)` via string concatenation (High —
/// clear injection point) or from a bare variable (Medium — depends on
/// where that variable came from), and RestTemplate calls whose first
/// argument is a variable rather than a literal. Classic SSRF (OWASP
/// A10): if an attacker controls the target host/path, the server can
/// be tricked into making requests to internal services, cloud metadata
/// endpoints, or arbitrary external hosts on the attacker's behalf.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let new_url_concat = Regex::new(r"new\s+URL\s*\([^)]*\+").unwrap();
    let new_url_variable = Regex::new(r"new\s+URL\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)").unwrap();
    let rest_template_variable = Regex::new(
        r"restTemplate\.(getForObject|getForEntity|exchange|postForObject)\s*\(\s*[A-Za-z_][A-Za-z0-9_]*"
    ).unwrap();

    let mut findings = Vec::new();

    for (i, line) in content.lines().enumerate() {
        if new_url_concat.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "ssrf".into(),
                severity: Severity::High,
                message: "URL built via string concatenation and likely fetched — if any part comes from user input, this is a Server-Side Request Forgery risk (OWASP A10): validate/allowlist the target host before making the request".into(),
                snippet: line.trim().to_string(),
            });
        } else if new_url_variable.is_match(line) || rest_template_variable.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "ssrf".into(),
                severity: Severity::Medium,
                message: "HTTP request built from a variable URL — verify it isn't derived from user input without validation against an allowlist; unrestricted server-side requests to attacker-controlled URLs is a classic SSRF vector (OWASP A10)".into(),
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
    fn flags_concatenated_url_as_high() {
        let code = r#"URL url = new URL(base + path);"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn flags_variable_url_as_medium() {
        let code = "URL url = new URL(avatarUrl);";
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_rest_template_variable() {
        let code = "restTemplate.getForObject(serviceUrl, String.class);";
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn does_not_flag_literal_url() {
        let code = r#"URL url = new URL("https://api.example.com/health");"#;
        let findings = check("Test.java", code);
        assert!(findings.is_empty());
    }
}
