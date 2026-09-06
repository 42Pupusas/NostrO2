//! The advisory scan: load the database, load the lockfile, report hits.

use crate::advisory::Advisory;
use crate::lockfile::{self, LockedPackage};
use crate::toml_mini::FrontMatter;

/// The result of one scan.
#[derive(Debug, Default)]
pub struct AuditReport {
    /// Locked packages in a vulnerable range.
    pub vulnerabilities: Vec<Finding>,
    /// Informational hits (unmaintained/unsound warnings) — reported but not
    /// exit-fatal.
    pub warnings: Vec<Finding>,
    /// Database entries that could not be read or parsed. A scan that
    /// silently skips advisories is weaker than it looks, so these fail the
    /// run.
    pub unreadable: Vec<String>,
    pub packages_scanned: usize,
    /// The advisory database's git revision, when it could be read.
    pub db_commit: Option<String>,
}

/// One locked package matched an advisory.
#[derive(Debug)]
pub struct Finding {
    pub advisory_id: String,
    pub package: String,
    pub locked_version: String,
    pub date: String,
    pub informational: Option<String>,
}

impl AuditReport {
    /// The header line for human output.
    pub fn summary(&self) -> String {
        let vintage = self
            .db_commit
            .as_deref()
            .map(|commit| format!(" (db {commit})"))
            .unwrap_or_default();
        format!(
            "scanned {} packages{}: {} vulnerabilities, {} warnings, {} unreadable advisories",
            self.packages_scanned,
            vintage,
            self.vulnerabilities.len(),
            self.warnings.len(),
            self.unreadable.len()
        )
    }

    /// Whether the scan is clean enough to pass: no vulnerable version, and
    /// no database entry we failed to examine.
    pub fn is_green(&self) -> bool {
        self.vulnerabilities.is_empty() && self.unreadable.is_empty()
    }
}

/// The advisory database's HEAD commit, so a report pins its vintage.
fn db_commit(db_path: &std::path::Path) -> Option<String> {
    let head = std::fs::read_to_string(db_path.join(".git/HEAD")).ok()?;
    let head = head.trim();
    let Some(revision) = head.strip_prefix("ref: ") else {
        return Some(head.to_owned());
    };
    std::fs::read_to_string(db_path.join(".git").join(revision))
        .ok()
        .map(|text| text.trim().to_owned())
}

/// Extract the TOML front matter between the opening and closing ``` fences.
fn split_front_matter(text: &str) -> Option<&str> {
    let start = text.find("```toml")? + "```toml".len();
    let end = text[start..].find("```")? + start;
    Some(text[start..end].trim())
}

/// Scan the lockfile against every advisory in the database.
pub fn scan(db_path: &std::path::Path, lock_path: &std::path::Path) -> Result<AuditReport, String> {
    let lock_text = std::fs::read_to_string(lock_path)
        .map_err(|error| format!("reading {}: {error}", lock_path.display()))?;
    let locked: Vec<LockedPackage> = lockfile::packages(&lock_text)?;
    let mut report = AuditReport {
        packages_scanned: locked.len(),
        db_commit: db_commit(db_path),
        ..AuditReport::default()
    };

    let crates_dir = db_path.join("crates");
    let mut package_dirs: Vec<std::path::PathBuf> = std::fs::read_dir(&crates_dir)
        .map_err(|error| {
            format!(
                "reading {}: {error} (is the advisory db cloned? \
                 git clone --depth 1 https://github.com/RustSec/advisory-db)",
                crates_dir.display()
            )
        })?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    package_dirs.sort();

    for package_dir in &package_dirs {
        let mut advisory_paths: Vec<std::path::PathBuf> = std::fs::read_dir(package_dir)
            .map_err(|error| format!("reading {}: {error}", package_dir.display()))?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "md"))
            .collect();
        // Advisory ids sort chronologically; the newest file for a package
        // carries the current status, and matching every file keeps the
        // report honest when one advisory's range is narrower than another's.
        advisory_paths.sort();

        for path in &advisory_paths {
            let name_for_error = path.display().to_string();
            let text = match std::fs::read_to_string(path) {
                Ok(text) => text,
                Err(_) => {
                    report.unreadable.push(name_for_error);
                    continue;
                }
            };
            let Some(front_text) = split_front_matter(&text) else {
                report.unreadable.push(name_for_error);
                continue;
            };
            let front = match FrontMatter::parse(front_text) {
                Ok(front) => front,
                Err(error) => {
                    report.unreadable.push(format!("{name_for_error}: {error}"));
                    continue;
                }
            };
            let advisory = match Advisory::from_front_matter(&front) {
                Ok(advisory) => advisory,
                Err(error) => {
                    report.unreadable.push(format!("{name_for_error}: {error}"));
                    continue;
                }
            };
            if advisory.is_withdrawn() {
                continue;
            }
            for locked_package in advisory.matches(&locked) {
                let finding = Finding {
                    advisory_id: advisory.id.clone(),
                    package: advisory.package.clone(),
                    locked_version: locked_package.version.to_string(),
                    date: advisory.date.clone(),
                    informational: advisory.informational.clone(),
                };
                match advisory.informational {
                    Some(_) => report.warnings.push(finding),
                    None => report.vulnerabilities.push(finding),
                }
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_db(root: &std::path::Path, package: &str, file: &str, front_matter: &str) {
        let dir = root.join("crates").join(package);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(file),
            format!("```toml\n{front_matter}```\n\nbody\n"),
        )
        .unwrap();
    }

    fn write_lock(root: &std::path::Path, text: &str) {
        std::fs::write(root.join("Cargo.lock"), text).unwrap();
    }

    #[test]
    fn a_vulnerable_lock_reports_a_finding() {
        let root = std::env::temp_dir().join("nostro2-audit-test-vulnerable");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        write_db(
            &root,
            "demo",
            "RUSTSEC-0000-0001.md",
            "[advisory]\nid = \"RUSTSEC-0000-0001\"\npackage = \"demo\"\ndate = \"2024-01-01\"\n\n[versions]\npatched = [\">= 2.0.0\"]\n",
        );
        write_lock(&root, "[[package]]\nname = \"demo\"\nversion = \"1.5.0\"\n");

        let report = scan(&root, &root.join("Cargo.lock")).unwrap();
        assert_eq!(report.vulnerabilities.len(), 1);
        assert_eq!(report.vulnerabilities[0].advisory_id, "RUSTSEC-0000-0001");
        assert_eq!(report.vulnerabilities[0].locked_version, "1.5.0");
        assert!(report.unreadable.is_empty());
        assert!(!report.is_green());
    }

    #[test]
    fn a_patched_lock_passes_and_an_unrelated_package_is_ignored() {
        let root = std::env::temp_dir().join("nostro2-audit-test-patched");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        write_db(
            &root,
            "demo",
            "RUSTSEC-0000-0001.md",
            "[advisory]\nid = \"RUSTSEC-0000-0001\"\npackage = \"demo\"\ndate = \"2024-01-01\"\n\n[versions]\npatched = [\">= 2.0.0\"]\n",
        );
        write_lock(&root, "[[package]]\nname = \"demo\"\nversion = \"2.3.1\"\n");

        let report = scan(&root, &root.join("Cargo.lock")).unwrap();
        assert!(report.vulnerabilities.is_empty());
        assert!(report.is_green());
    }

    #[test]
    fn informational_hits_warn_without_failing() {
        let root = std::env::temp_dir().join("nostro2-audit-test-info");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        write_db(
            &root,
            "old",
            "RUSTSEC-0000-0002.md",
            "[advisory]\nid = \"RUSTSEC-0000-0002\"\npackage = \"old\"\ndate = \"2024-01-01\"\ninformational = \"unmaintained\"\n\n[versions]\n",
        );
        write_lock(&root, "[[package]]\nname = \"old\"\nversion = \"0.1.0\"\n");

        let report = scan(&root, &root.join("Cargo.lock")).unwrap();
        assert!(report.vulnerabilities.is_empty());
        assert_eq!(report.warnings.len(), 1);
        assert_eq!(
            report.warnings[0].informational.as_deref(),
            Some("unmaintained")
        );
        assert!(report.is_green());
    }

    #[test]
    fn an_unparsable_advisory_fails_the_scan() {
        let root = std::env::temp_dir().join("nostro2-audit-test-broken");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("crates/demo")).unwrap();
        std::fs::write(
            root.join("crates/demo/RUSTSEC-0000-0003.md"),
            "no front matter\n",
        )
        .unwrap();
        write_lock(&root, "[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n");

        let report = scan(&root, &root.join("Cargo.lock")).unwrap();
        assert_eq!(report.unreadable.len(), 1);
        assert!(report.unreadable[0].contains("RUSTSEC-0000-0003.md"));
        assert!(!report.is_green());
    }

    #[test]
    fn front_matter_split_finds_the_fenced_block() {
        let text = "```toml\n[advisory]\nid = \"X\"\n```\nbody";
        assert_eq!(split_front_matter(text), Some("[advisory]\nid = \"X\""));
        assert_eq!(split_front_matter("no fences"), None);
    }

    #[test]
    fn the_report_summary_counts_everything() {
        let report = AuditReport {
            packages_scanned: 42,
            ..AuditReport::default()
        };
        assert!(report.summary().contains("42 packages"));
        assert!(report.is_green());
    }

    #[test]
    fn a_missing_database_is_an_error_not_an_empty_scan() {
        let lock = std::env::temp_dir().join("nostro2-audit-test-lock");
        std::fs::write(&lock, "[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n").unwrap();
        let error = scan(std::path::Path::new("/nonexistent-db"), &lock).unwrap_err();
        assert!(error.contains("is the advisory db cloned"), "{error}");
    }
}
