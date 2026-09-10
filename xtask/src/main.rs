//! Workspace verification tools.
//!
//! `matrix` builds, lints, and tests every supported feature combination:
//! cargo unifies features across normal and dev dependency graphs, so a
//! dev-dependency pinning one backend makes the other impossible to test and
//! the untested one breaks silently. `audit` matches Cargo.lock against the
//! RustSec advisory database.

mod advisory;
mod advisory_db;
mod audit;
mod cli;
mod combo;
mod fuzz;
mod lockfile;
mod matrix;
mod runner;
mod toml_mini;

/// The command line entry point.
struct Cli {
    subcommand: cli::Subcommand,
}

impl Cli {
    fn main(self) -> std::process::ExitCode {
        match self.subcommand {
            cli::Subcommand::Matrix => Self::matrix(),
            cli::Subcommand::Audit => Self::audit(),
            cli::Subcommand::Help => {
                cli::print_help();
                std::process::ExitCode::SUCCESS
            }
        }
    }

    fn matrix() -> std::process::ExitCode {
        let matrix = matrix::Matrix::new();
        let runner = runner::Runner::new();
        let jobs = matrix.jobs();

        // The fuzz targets are one extra job on the end: they live outside
        // the workspace, so nothing else ever compiles them.
        let total = jobs.len() + 1;
        println!("running {total} jobs\n");

        // Each job rebuilds from scratch, because every combination changes
        // the feature set. Announce the job before running it: a run that
        // prints nothing for minutes is indistinguishable from a hang.
        let started = std::time::Instant::now();
        let mut outcomes = Vec::with_capacity(total);
        for (index, (combo, task)) in jobs.into_iter().enumerate() {
            print!(
                "[{:>2}/{total}] {} {} ... ",
                index + 1,
                task.name(),
                combo.label()
            );
            Self::flush();

            let job_started = std::time::Instant::now();
            let outcome = runner.run(&combo, task);
            println!(
                "{} ({:.1}s)",
                if outcome.passed() { "ok" } else { "FAIL" },
                job_started.elapsed().as_secs_f64()
            );
            outcomes.push(outcome);
        }

        let fuzz = fuzz::FuzzWorkspace::new();
        print!("[{total}/{total}] check {} ... ", fuzz.label());
        Self::flush();
        let job_started = std::time::Instant::now();
        let outcome = fuzz.check();
        println!(
            "{} ({:.1}s)",
            if outcome.passed() { "ok" } else { "FAIL" },
            job_started.elapsed().as_secs_f64()
        );
        outcomes.push(outcome);

        let report = runner::Report::new(outcomes);
        println!(
            "\n{} in {:.1}s",
            report.summary(),
            started.elapsed().as_secs_f64()
        );

        for failure in report.failures() {
            println!("\n=== {} ===\n{}", failure.label(), failure.output());
        }

        if report.is_green() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        }
    }

    fn audit() -> std::process::ExitCode {
        let started = std::time::Instant::now();
        let db_path = match advisory_db::AdvisoryDb::from_env().resolve() {
            Ok(path) => path,
            Err(error) => {
                eprintln!("audit: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let lock_path = std::path::PathBuf::from("Cargo.lock");
        println!(
            "scanning {} against {}",
            lock_path.display(),
            db_path.display()
        );
        let report = match audit::scan(&db_path, &lock_path) {
            Ok(report) => report,
            Err(error) => {
                eprintln!("audit: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        cli::print_report(&report);
        println!("finished in {:.1}s", started.elapsed().as_secs_f64());
        if report.is_green() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        }
    }

    /// Pushes the pending line out before a job starts, so the label is
    /// visible while the job runs rather than after it ends.
    fn flush() {
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
    }
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let subcommand = match cli::Subcommand::parse(&args) {
        Ok(subcommand) => subcommand,
        Err(error) => {
            eprintln!("xtask: {error}");
            cli::print_help();
            return std::process::ExitCode::FAILURE;
        }
    };
    Cli { subcommand }.main()
}
