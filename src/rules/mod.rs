mod sql_injection;
mod hardcoded_secrets;
mod insecure_deserialization;
mod weak_crypto;
mod path_traversal;
mod xxe;
mod permissive_cors;
mod command_injection;
mod insecure_random;
mod disabled_tls_verification;
mod sensitive_data_logging;
mod ssrf;

use serde::Serialize;
use std::path::Path;

#[derive(Debug, Serialize, Clone, Copy, PartialEq, PartialOrd)]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub severity: Severity,
    pub message: String,
    pub snippet: String,
}

pub fn run_all(file: &Path, content: &str) -> Vec<Finding> {
    let file_str = file.to_string_lossy().to_string();
    let mut findings = Vec::new();

    findings.extend(sql_injection::check(&file_str, content));
    findings.extend(hardcoded_secrets::check(&file_str, content));
    findings.extend(insecure_deserialization::check(&file_str, content));
    findings.extend(weak_crypto::check(&file_str, content));
    findings.extend(path_traversal::check(&file_str, content));
    findings.extend(xxe::check(&file_str, content));
    findings.extend(permissive_cors::check(&file_str, content));
    findings.extend(command_injection::check(&file_str, content));
    findings.extend(insecure_random::check(&file_str, content));
    findings.extend(disabled_tls_verification::check(&file_str, content));
    findings.extend(sensitive_data_logging::check(&file_str, content));
    findings.extend(ssrf::check(&file_str, content));

    findings.retain(|f| !f.snippet.contains("javasast-ignore"));

    findings
}
