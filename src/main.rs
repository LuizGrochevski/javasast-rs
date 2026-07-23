use clap::Parser;
use anyhow::Result;

mod scanner;
mod rules;
mod report;

use rules::Severity;

#[derive(Parser)]
#[command(name = "javasast-rs", about = "Minimal static analysis tool for Java source code")]
struct Cli {
    /// Path to a .java file or a directory to scan recursively
    #[arg(short, long)]
    path: String,

    /// Additional export format: json or markdown
    #[arg(long, value_parser = ["json", "markdown"])]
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

    let files = scanner::collect_java_files(&cli.path, &cli.exclude)?;
    println!("Scanning {} Java file(s)...", files.len());

    let mut all_findings = Vec::new();
    for file in &files {
        let content = std::fs::read_to_string(file)?;
        all_findings.extend(rules::run_all(file, &content));
    }

    report::print_terminal(&all_findings);

    if let Some(format) = cli.output {
        let out_path = cli.out_file.clone().unwrap_or_else(|| {
            if format == "json" { "report.json".to_string() } else { "report.md".to_string() }
        });

        let content = match format.as_str() {
            "json" => report::to_json(&all_findings)?,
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
