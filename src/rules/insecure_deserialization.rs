use regex::Regex;
use super::{Finding, Severity};

/// Flags use of Java's native deserialization (ObjectInputStream/readObject)
/// and XMLDecoder — both are classic gadgets for insecure deserialization
/// (OWASP A08) when fed untrusted input.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let ois = Regex::new(r"\bObjectInputStream\b").unwrap();
    let read_object = Regex::new(r"\.readObject\s*\(").unwrap();
    let xml_decoder = Regex::new(r"\bXMLDecoder\b").unwrap();

    let mut findings = Vec::new();

    for (i, line) in content.lines().enumerate() {
        if ois.is_match(line) || read_object.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "insecure_deserialization".into(),
                severity: Severity::High,
                message: "Native Java deserialization found — deserializing untrusted data with ObjectInputStream/readObject is a known RCE vector (OWASP A08)".into(),
                snippet: line.trim().to_string(),
            });
        }
        if xml_decoder.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "insecure_deserialization".into(),
                severity: Severity::High,
                message: "XMLDecoder found — known to allow arbitrary code execution when parsing untrusted XML".into(),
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
    fn flags_object_input_stream() {
        let code = "ObjectInputStream ois = new ObjectInputStream(in);";
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn flags_xml_decoder() {
        let code = "XMLDecoder decoder = new XMLDecoder(in);";
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn does_not_flag_json_parsing() {
        let code = "ObjectMapper mapper = new ObjectMapper();";
        let findings = check("Test.java", code);
        assert!(findings.is_empty());
    }
}
