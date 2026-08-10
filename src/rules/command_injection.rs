use super::{Finding, Severity};
use regex::Regex;

/// Flags Runtime.exec()/ProcessBuilder calls where the command/args look
/// like they're built via string concatenation — a classic OS command
/// injection vector (OWASP A03) if any part comes from untrusted input.
/// Also flags Runtime.exec(String) with a single string argument even
/// without concatenation, since passing a whole command as one string
/// (rather than a String[] of fixed args) is itself risky: the shell
/// tokenizes it, so embedded spaces/metacharacters change what actually runs.
pub fn check(file: &str, content: &str) -> Vec<Finding> {
    let exec_concat = Regex::new(r"\.exec\s*\([^)]*\+").unwrap();
    let exec_single_string = Regex::new(r#"\.exec\s*\(\s*"[^"]*"\s*\)"#).unwrap();
    let exec_variable = Regex::new(r"\.exec\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)").unwrap();
    let process_builder_concat = Regex::new(r"new\s+ProcessBuilder\s*\([^)]*\+").unwrap();

    let mut findings = Vec::new();

    for (i, line) in content.lines().enumerate() {
        if exec_concat.is_match(line) || process_builder_concat.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "command_injection".into(),
                severity: Severity::High,
                message: "Possible OS command injection: command built with string concatenation and passed to exec()/ProcessBuilder — if any part comes from untrusted input, an attacker can inject shell metacharacters or extra commands".into(),
                snippet: line.trim().to_string(),
            });
        } else if exec_variable.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "command_injection".into(),
                severity: Severity::Medium,
                message: "Runtime.exec() called with a variable — verify it isn't built from untrusted input; prefer ProcessBuilder with a fixed argument list (String[]) over a single command string".into(),
                snippet: line.trim().to_string(),
            });
        } else if exec_single_string.is_match(line) {
            findings.push(Finding {
                file: file.to_string(),
                line: i + 1,
                rule: "command_injection".into(),
                severity: Severity::Low,
                message: "Runtime.exec(String) with a literal command — low risk here since it's hardcoded, but this pattern is fragile: prefer ProcessBuilder with a String[] of args if this ever needs dynamic input".into(),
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
    fn flags_concatenated_exec_as_high() {
        let code = r#"Runtime.getRuntime().exec("ping -c 1 " + userHost);"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn flags_variable_exec_as_medium() {
        let code = "Runtime.getRuntime().exec(cmd);";
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn flags_literal_exec_as_low() {
        let code = r#"Runtime.getRuntime().exec("ls -la");"#;
        let findings = check("Test.java", code);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);
    }
}
