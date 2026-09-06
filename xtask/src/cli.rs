//! Command line entry point: `matrix` (default) and `audit` subcommands.

use crate::audit::AuditReport;

/// Which verification the caller asked for.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Subcommand {
    /// Build/test/lint every feature combination (the default, and the
    /// historical behaviour of running xtask with no arguments).
    Matrix,
    /// Match Cargo.lock against the RustSec advisory database.
    Audit,
    /// Print usage.
    Help,
}

impl Subcommand {
    /// Parse argv-style tokens. An unknown subcommand is an error rather
    /// than a silent fall-through to the matrix: a typo'd `cargo run -p
    /// xtask -- auditt` must not run 51 jobs by accident.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let Some(first) = args.first() else {
            return Ok(Self::Matrix);
        };
        match first.as_str() {
            "matrix" => Ok(Self::Matrix),
            "audit" => Ok(Self::Audit),
            "help" | "--help" | "-h" => Ok(Self::Help),
            other => Err(format!(
                "unknown subcommand {other:?} (try `matrix`, `audit`, or `help`)"
            )),
        }
    }
}

/// Render a finished scan for the terminal.
pub fn print_report(report: &AuditReport) {
    println!("{}", report.summary());
    if !report.warnings.is_empty() {
        println!("\nwarnings (informational advisories):");
        for finding in &report.warnings {
            println!(
                "  {} {} {} (informational: {})",
                finding.advisory_id,
                finding.package,
                finding.locked_version,
                finding.informational.as_deref().unwrap_or("?")
            );
        }
    }
    if !report.vulnerabilities.is_empty() {
        println!("\nvulnerabilities:");
        for finding in &report.vulnerabilities {
            println!(
                "  {} {} {} ({})",
                finding.advisory_id, finding.package, finding.locked_version, finding.date
            );
        }
    }
    if !report.unreadable.is_empty() {
        println!("\nunreadable advisories:");
        for entry in &report.unreadable {
            println!("  {entry}");
        }
    }
}

/// Print usage text.
pub fn print_help() {
    println!(
        "usage: cargo run -p xtask -- [matrix|audit|help]\n\
         \n       matrix  build/test/lint every feature combination (default)\n\
         \n       audit   scan Cargo.lock against the RustSec advisory db \
         (pass AUDIT_DB_PATH to pin a checkout; clones on demand)"
    );
}
