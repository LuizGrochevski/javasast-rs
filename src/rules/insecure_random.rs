use super::{Finding, Severity};
use regex::Regex;

/// Flags java.util.Random instantiation. java.util.Random is a
/// predictable, seeded PRNG — fine for games/simulations, but insecure
/// for anything security-sensitive (tokens, session IDs, passwords,
/// keys, OTPs), since its output can be predicted from a handful of
/// samples. If the variable/method name nearby suggests a security
/// context, this is flagged High; otherwise Low, since plain
/// `new Random()` isn't inherently wrong — it depends on what it's used for.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let new_random = Regex::new(r"new\s+Random\s*\(").unwrap();
    let security_context =
        Regex::new(r"(?i)(token|password|passwd|secret|session|otp|key|salt|nonce|credential)")
            .unwrap();

    let mut findings = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    for (i, line) in lines.iter().enumerate() {
        if new_random.is_match(line) {
            // Look at this line plus a small window around it for
            // security-sensitive naming context (variable names, nearby
            // comments, or the containing method signature).
            let window_start = i.saturating_sub(3);
            let window_end = (i + 3).min(lines.len());
            let window = lines[window_start..window_end].join("\n");

            if security_context.is_match(&window) {
                findings.push(Finding {
                    file: file.to_string(),
                    line: i + 1,
                    rule: "insecure_random".into(),
                    severity: Severity::High,
                    message: "java.util.Random used near security-sensitive naming (token/password/session/key/etc) — Random is predictable and unsuitable for security purposes; use java.security.SecureRandom instead".into(),
                    snippet: line.trim().to_string(),
                });
            } else {
                findings.push(Finding {
                    file: file.to_string(),
                    line: i + 1,
                    rule: "insecure_random".into(),
                    severity: Severity::Low,
                    message: "java.util.Random found — fine for non-security use (games, sampling, jitter), but if this value is ever used for anything security-sensitive, switch to java.security.SecureRandom".into(),
                    snippet: line.trim().to_string(),
                });
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_random_near_token_context_as_high() {
        let code = "public String generateSessionToken() {\n    Random random = new Random();\n    return String.valueOf(random.nextLong());\n}";
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn flags_random_without_context_as_low() {
        let code = "public int rollDice() {\n    Random random = new Random();\n    return random.nextInt(6) + 1;\n}";
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);
    }
}
