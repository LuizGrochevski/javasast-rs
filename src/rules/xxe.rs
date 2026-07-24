use regex::Regex;
use super::{Finding, Severity};

/// File-level check (not line-by-line): Java's default XML parsers
/// (DocumentBuilderFactory, SAXParserFactory, XMLInputFactory,
/// TransformerFactory) are vulnerable to XXE unless external entity
/// resolution is explicitly disabled. If a file creates one of these
/// factories but never references a known hardening call/constant
/// anywhere in the file, it's flagged for manual review.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let factory_new = Regex::new(
        r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\s*\("
    ).unwrap();

    let hardening_present = content.contains("FEATURE_SECURE_PROCESSING")
        || content.contains("disallow-doctype-decl")
        || content.contains("setExpandEntityReferences(false)")
        || content.contains("ACCESS_EXTERNAL_DTD")
        || content.contains("external-general-entities");

    let mut findings = Vec::new();

    if hardening_present {
        return findings;
    }

    for (i, line) in content.lines().enumerate() {
        if factory_new.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "xxe".into(),
                severity: Severity::High,
                message: "XML parser factory created with no visible XXE hardening in this file (e.g. FEATURE_SECURE_PROCESSING, disallow-doctype-decl) — vulnerable to XML External Entity attacks by default (OWASP A05)".into(),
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
    fn flags_unhardened_factory() {
        let code = "DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();";
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn does_not_flag_hardened_factory() {
        let code = r#"
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        "#;
        let findings = check("Test.java", code);
        assert!(findings.is_empty());
    }
}
