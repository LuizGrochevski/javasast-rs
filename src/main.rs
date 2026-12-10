use anyhow::Result;
use clap::Parser;
use rayon::prelude::*;

mod baseline;
mod report;
mod rules;
mod scanner;

use rules::{Finding, Severity};

#[derive(Parser)]
#[command(
    name = "javasast-rs",
    about = "Minimal static analysis tool for Java source code"
)]
struct Cli {
    /// Path to a .java file or a directory to scan recursively
    #[arg(short, long)]
    path: String,

    /// Additional export format: json, markdown, or sarif
    #[arg(long, value_parser = ["json", "markdown", "sarif"])]
    output: Option<String>,

    /// File path to write the exported report to (required if --output is set)
    #[arg(long)]
    out_file: Option<String>,

    /// Extra path substrings to exclude from scanning, on top of whatever
    /// .gitignore already excludes. Repeatable: --exclude foo --exclude bar
    #[arg(long)]
    exclude: Vec<String>,

    /// Exit with a non-zero status if any finding at or above this
    /// severity is present. Useful for CI pipelines. One of: low, medium, high
    #[arg(long, value_parser = ["low", "medium", "high"])]
    fail_on: Option<String>,

    /// Write the current findings to a baseline file and exit.
    #[arg(long)]
    save_baseline: Option<String>,

    /// Compare findings against a baseline file and only report NEW findings.
    #[arg(long)]
    baseline: Option<String>,
}

fn severity_from_str(s: &str) -> Severity {
    match s {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        _ => Severity::High,
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // Configuration problems (missing path, nothing to scan) exit with 2,
    // distinct from --fail-on's 1, so CI never mistakes a broken setup for
    // a clean scan — or for a real finding.
    let files = match scanner::collect_java_files(&cli.path, &cli.exclude) {
        Ok(files) => files,
        Err(e) => {
            eprintln!("error: {:#}", e);
            std::process::exit(2);
        }
    };
    if files.is_empty() {
        eprintln!(
            "error: no .java files found under {} — check --path and --exclude",
            cli.path
        );
        std::process::exit(2);
    }
    println!("Scanning {} Java file(s)...", files.len());

    // Each file is read and scanned independently, so this parallelizes
    // cleanly across threads via rayon — a meaningful win on large
    // codebases with hundreds/thousands of files, since regex matching
    // per file is the dominant cost. Results are sorted afterward since
    // parallel completion order isn't deterministic run-to-run.
    let mut all_findings: Vec<Finding> = files
        .par_iter()
        .filter_map(|file| match scanner::read_source(file) {
            Ok(src) => {
                if src.latin1_fallback {
                    eprintln!(
                        "warning: {} is not valid UTF-8, decoded as ISO-8859-1",
                        file.display()
                    );
                }
                Some((file, src.content))
            }
            Err(e) => {
                eprintln!("warning: skipping {:#}", e);
                None
            }
        })
        .flat_map(|(file, content)| rules::run_all(file, &content))
        .collect();

    all_findings.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));

    if let Some(save_path) = cli.save_baseline {
        baseline::save(&all_findings, &save_path)?;
        println!(
            "Baseline saved to {} ({} findings marked as known)",
            save_path,
            all_findings.len()
        );
        return Ok(());
    }

    let mut known_count = 0;
    if let Some(baseline_path) = &cli.baseline {
        let baseline_set = baseline::load(baseline_path)?;
        let (new_findings, known) = baseline::split_new(all_findings, &baseline_set);
        all_findings = new_findings;
        known_count = known;
    }

    report::print_terminal(&all_findings);

    if known_count > 0 {
        println!(
            "({} additional finding(s) suppressed — already present in baseline {})",
            known_count,
            cli.baseline.as_deref().unwrap_or("")
        );
    }

    if let Some(format) = cli.output {
        let out_path = cli
            .out_file
            .clone()
            .unwrap_or_else(|| match format.as_str() {
                "json" => "report.json".to_string(),
                "sarif" => "report.sarif".to_string(),
                _ => "report.md".to_string(),
            });

        let content = match format.as_str() {
            "json" => report::to_json(&all_findings)?,
            "sarif" => report::to_sarif(&all_findings)?,
            "markdown" => report::to_markdown(&all_findings, &cli.path),
            _ => unreachable!(),
        };

        std::fs::write(&out_path, content)?;
        println!("\nReport written to {}", out_path);
    }

    if let Some(threshold_str) = cli.fail_on {
        let threshold = severity_from_str(&threshold_str);
        let should_fail = all_findings.iter().any(|f| f.severity >= threshold);
        if should_fail {
            std::process::exit(1);
        }
    }

    Ok(())
}
