use super::{Finding, Severity};
use regex::Regex;

/// Flags explicit wildcard CORS configuration: @CrossOrigin(origins = "*"),
/// Spring's .allowedOrigins("*"), or a raw
/// Access-Control-Allow-Origin: * header/string.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let cross_origin_wildcard = Regex::new(r#"@CrossOrigin\s*\([^)]*origins\s*=\s*"\*""#).unwrap();
    let allowed_origins_wildcard = Regex::new(r#"\.allowedOrigins\s*\(\s*"\*"\s*\)"#).unwrap();
    let raw_header_wildcard = Regex::new(r#"Access-Control-Allow-Origin[^\n]*\*"#).unwrap();

    let mut findings = Vec::new();

    for (i, line) in content.lines().enumerate() {
        if cross_origin_wildcard.is_match(line)
            || allowed_origins_wildcard.is_match(line)
            || raw_header_wildcard.is_match(line)
        {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "permissive_cors".into(),
                severity: Severity::Medium,
                message: "Wildcard CORS origin ('*') found — allows any site to make credentialed cross-origin requests; scope to specific trusted origins instead".into(),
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
    fn flags_wildcard_cross_origin() {
        let code = r#"@CrossOrigin(origins = "*")"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_wildcard_allowed_origins() {
        let code = r#"registry.addMapping("/**").allowedOrigins("*");"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn does_not_flag_specific_origin() {
        let code = r#"@CrossOrigin(origins = "https://example.com")"#;
        let findings = check("Test.java", code);
        assert!(findings.is_empty());
    }
}
