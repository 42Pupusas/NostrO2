//! The advisory model and the affected-version decision.

use crate::lockfile::LockedPackage;
use crate::toml_mini::FrontMatter;

/// One RustSec advisory, reduced to what a version match needs.
#[derive(Debug, Clone, PartialEq)]
pub struct Advisory {
    /// `RUSTSEC-YYYY-NNNN` identifier.
    pub id: String,
    /// The crates.io package the advisory is about.
    pub package: String,
    /// Publication date, `YYYY-MM-DD`.
    pub date: String,
    /// Retraction date, when the database has withdrawn the advisory. A
    /// withdrawn advisory is history, not a finding.
    pub withdrawn: Option<String>,
    /// Version requirements that are free of the vulnerability.
    pub patched: Vec<String>,
    /// Version requirements explicitly exempted from the vulnerability.
    pub unaffected: Vec<String>,
    /// Whether the advisory is informational (unmaintained, soundness gap,
    /// notice) rather than a vulnerability. The field is the category string
    /// itself, matching the database.
    pub informational: Option<String>,
}

impl Advisory {
    /// Build from a parsed front matter. The identifier and package are the
    /// two fields every advisory carries; their absence is a database fault
    /// rather than something to scan past.
    pub fn from_front_matter(front: &FrontMatter) -> Result<Self, String> {
        let id = front
            .string("advisory", "id")
            .ok_or_else(|| "missing advisory.id".to_owned())?;
        let package = front
            .string("advisory", "package")
            .ok_or_else(|| "missing advisory.package".to_owned())?;
        let date = front.string("advisory", "date").unwrap_or_default();
        let withdrawn = front.string("advisory", "withdrawn");
        let patched = front.strings("versions", "patched");
        let unaffected = front.strings("versions", "unaffected");
        let informational = front.string("advisory", "informational");
        Ok(Self {
            id,
            package,
            date,
            withdrawn,
            patched,
            unaffected,
            informational,
        })
    }

    /// Whether `version` of the package falls in the vulnerable range.
    ///
    /// `patched` wins over `unaffected` when both name the version: a version
    /// listed in both is treated as safe, matching the upstream tool, and the
    /// database marks the whole line fixed in that case.
    pub fn affects(&self, version: &semver::Version) -> bool {
        let in_vulnerable_range = self.patched.iter().all(|req| {
            matches!(req.parse::<semver::VersionReq>(), Ok(parsed) if !parsed.matches(version))
        });
        let explicitly_exempt = self.unaffected.iter().any(|req| {
            matches!(req.parse::<semver::VersionReq>(), Ok(parsed) if parsed.matches(version))
        });
        in_vulnerable_range && !explicitly_exempt
    }

    /// Whether this advisory should produce a finding at all. Withdrawn
    /// advisories are skipped: the database retracts them, and upstream
    /// tooling follows suit.
    pub fn is_withdrawn(&self) -> bool {
        self.withdrawn.is_some()
    }

    /// Match **every** locked version of the package: lockfiles can carry
    /// several versions of one crate side by side, and matching only the
    /// first would silently drop findings.
    pub fn matches<'a>(
        &'a self,
        locked: &'a [LockedPackage],
    ) -> impl Iterator<Item = &'a LockedPackage> + 'a {
        locked
            .iter()
            .filter(move |package| package.name == self.package)
            .filter(move |package| self.affects(&package.version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advisory(patched: &[&str], unaffected: &[&str]) -> Advisory {
        Advisory {
            id: "RUSTSEC-0000-0001".into(),
            package: "demo".into(),
            date: "2024-01-01".into(),
            withdrawn: None,
            patched: patched.iter().map(|s| s.to_string()).collect(),
            unaffected: unaffected.iter().map(|s| s.to_string()).collect(),
            informational: None,
        }
    }

    fn version(text: &str) -> semver::Version {
        text.parse().unwrap()
    }

    fn lock(pairs: &[(&str, &str)]) -> Vec<LockedPackage> {
        pairs
            .iter()
            .map(|(name, version)| LockedPackage {
                name: (*name).to_owned(),
                version: version.parse().unwrap(),
            })
            .collect()
    }

    #[test]
    fn versions_below_the_patch_are_affected() {
        let a = advisory(&[">= 0.23.18"], &[]);
        assert!(a.affects(&version("0.23.17")));
        assert!(!a.affects(&version("0.23.18")));
        assert!(!a.affects(&version("0.24.0")));
    }

    #[test]
    fn unaffected_ranges_exempt_their_versions() {
        let a = advisory(&[">= 0.23.18"], &["< 0.23"]);
        assert!(!a.affects(&version("0.22.1")));
        assert!(a.affects(&version("0.23.17")));
    }

    #[test]
    fn a_version_in_both_lists_is_safe() {
        let a = advisory(&[">= 0.23.18"], &[">= 0.23, < 0.23.13"]);
        assert!(!a.affects(&version("0.23.5")));
    }

    #[test]
    fn an_advisory_without_ranges_flags_everything() {
        let a = advisory(&[], &[]);
        assert!(a.affects(&version("1.0.0")));
    }

    #[test]
    fn every_locked_version_of_a_package_is_matched() {
        let a = advisory(&[">= 2.0.0"], &[]);
        let locked = lock(&[("demo", "1.0.0"), ("demo", "2.1.0"), ("other", "1.0.0")]);
        let hits: Vec<String> = a
            .matches(&locked)
            .map(|package| package.version.to_string())
            .collect();
        assert_eq!(hits, vec!["1.0.0"]);
    }

    #[test]
    fn a_withdrawn_advisory_is_flagged_for_the_scan_to_skip() {
        let mut a = advisory(&[], &[]);
        assert!(!a.is_withdrawn());
        a.withdrawn = Some("2025-02-22".into());
        assert!(a.is_withdrawn());
    }
}
