use super::{Finding, Severity};
use regex::Regex;

/// Flags two classic patterns that disable TLS certificate validation
/// entirely (OWASP A02/A05 — cryptographic/transport-layer failure):
///
/// 1. A HostnameVerifier whose verify() always returns true, accepting
///    any hostname regardless of what the certificate actually says.
/// 2. A TrustManager class/anonymous implementation (X509TrustManager)
///    that never throws in checkClientTrusted/checkServerTrusted —
///    the "trust everyone" pattern often used to silence cert errors
///    in dev and accidentally shipped to production.
///
/// This is a file-level heuristic rather than pure line matching: it
/// looks for the interface/method being implemented and checks whether
/// the surrounding body actually performs a check, since a one-line
/// regex can't reliably tell an empty trust-all method from a real one.
/// The reported line points at the actual verify()/checkXTrusted method
/// signature, not just the first mention of the interface name (e.g. an
/// import), so the finding lands where a reader would expect to look.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    let hostname_verifier_iface = Regex::new(r"\bHostnameVerifier\b").unwrap();
    let verify_returns_true =
        Regex::new(r"(?s)\bboolean\s+verify\s*\([^)]*\)\s*\{\s*return\s+true\s*;\s*\}").unwrap();

    if hostname_verifier_iface.is_match(content) && verify_returns_true.is_match(content) {
        let line_idx = content
            .lines()
            .position(|l| l.contains("verify") && l.contains("boolean"))
            .or_else(|| content.lines().position(|l| l.contains("HostnameVerifier")))
            .unwrap_or(0);

        findings.push(Finding {
            file: file.to_string(),
            line: line_idx + 1,
            rule: "disabled_tls_verification".into(),
            severity: Severity::High,
            message: "HostnameVerifier found whose verify() always returns true — this disables hostname validation entirely, allowing MITM attacks even with TLS in use".into(),
            snippet: content.lines().nth(line_idx).unwrap_or("").trim().to_string(),
        });
    }

    let trust_manager_iface = Regex::new(r"\bX509TrustManager\b").unwrap();
    let check_trusted_method =
        Regex::new(r"(?s)(checkClientTrusted|checkServerTrusted)\s*\([^)]*\)[^{]*\{([^}]*)\}")
            .unwrap();

    if trust_manager_iface.is_match(content) {
        let mut any_real_check = false;
        for cap in check_trusted_method.captures_iter(content) {
            let body = &cap[2];
            if !(body.trim().is_empty() || !(body.contains("throw") || body.contains("delegate"))) {
                any_real_check = true;
            }
        }

        if !any_real_check {
            let line_idx = content
                .lines()
                .position(|l| l.contains("checkClientTrusted") || l.contains("checkServerTrusted"))
                .or_else(|| content.lines().position(|l| l.contains("X509TrustManager")))
                .unwrap_or(0);

            findings.push(Finding {
                file: file.to_string(),
                line: line_idx + 1,
                rule: "disabled_tls_verification".into(),
                severity: Severity::High,
                message: "X509TrustManager found with no visible certificate validation in checkClientTrusted/checkServerTrusted (no throw) — this trusts any certificate, completely defeating TLS's protection against MITM attacks".into(),
                snippet: content.lines().nth(line_idx).unwrap_or("").trim().to_string(),
            });
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_trust_all_hostname_verifier() {
        let code = r#"
            HostnameVerifier hv = new HostnameVerifier() {
                public boolean verify(String hostname, SSLSession session) {
                    return true;
                }
            };
        "#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn flags_trust_all_trust_manager() {
        let code = r#"
            X509TrustManager tm = new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] chain, String authType) {
                }
                public void checkServerTrusted(X509Certificate[] chain, String authType) {
                }
                public X509Certificate[] getAcceptedIssuers() {
                    return null;
                }
            };
        "#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn does_not_flag_real_trust_manager() {
        let code = r#"
            X509TrustManager tm = new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] chain, String authType) {
                    throw new CertificateException("not trusted");
                }
                public void checkServerTrusted(X509Certificate[] chain, String authType) {
                    throw new CertificateException("not trusted");
                }
                public X509Certificate[] getAcceptedIssuers() {
                    return null;
                }
            };
        "#;
        let findings = check("Test.java", code);
        assert!(findings.is_empty());
    }
}
