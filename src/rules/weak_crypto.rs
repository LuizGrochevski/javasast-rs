use super::{Finding, Severity};
use regex::Regex;

/// Flags use of broken/weak crypto primitives: MD5, SHA-1 for security
/// purposes, DES, and ECB cipher mode.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let weak_algo =
        Regex::new(r#"(?i)MessageDigest\.getInstance\s*\(\s*"(MD5|SHA-1|SHA1)""#).unwrap();
    let des = Regex::new(r#"(?i)Cipher\.getInstance\s*\(\s*"DES"#).unwrap();
    let ecb = Regex::new(r#"(?i)/ECB/"#).unwrap();

    let mut findings = Vec::new();

    for (i, line) in content.lines().enumerate() {
        if weak_algo.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "weak_crypto".into(),
                severity: Severity::Medium,
                message: "Weak hash algorithm (MD5/SHA-1) — use SHA-256 or better for security-sensitive hashing".into(),
                snippet: line.trim().to_string(),
            });
        }
        if des.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "weak_crypto".into(),
                severity: Severity::High,
                message: "DES cipher found — DES is broken, use AES instead".into(),
                snippet: line.trim().to_string(),
            });
        }
        if ecb.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "weak_crypto".into(),
                severity: Severity::High,
                message: "ECB cipher mode found — ECB leaks patterns in plaintext, use GCM or CBC with a random IV instead".into(),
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
    fn flags_md5() {
        let code = r#"MessageDigest md = MessageDigest.getInstance("MD5");"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_des_ecb() {
        let code = r#"Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 2); // DES + ECB both fire
    }

    #[test]
    fn does_not_flag_sha256() {
        let code = r#"MessageDigest md = MessageDigest.getInstance("SHA-256");"#;
        let findings = check("Test.java", code);
        assert!(findings.is_empty());
    }
}
