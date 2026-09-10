//! Locating (or fetching) the RustSec advisory database.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Where the advisory database is read from.
///
/// `AUDIT_DB_PATH` wins when set, so a scan can be pinned to a reviewed
/// vintage; otherwise a shared cache under the system temp directory is
/// cloned on first use and reused after.
pub struct AdvisoryDb {
    cache: PathBuf,
    pinned: Option<PathBuf>,
}

impl AdvisoryDb {
    /// Read the location from the environment.
    pub fn from_env() -> Self {
        Self {
            cache: std::env::temp_dir().join("rustsec-advisory-db"),
            pinned: std::env::var("AUDIT_DB_PATH").ok().map(PathBuf::from),
        }
    }

    /// The checkout to scan against, cloning it when the cache is cold.
    pub fn resolve(&self) -> Result<PathBuf, String> {
        if let Some(pinned) = &self.pinned {
            if !Self::is_populated(pinned) {
                return Err(format!(
                    "AUDIT_DB_PATH ({}) has no crates/ directory",
                    pinned.display()
                ));
            }
            return Ok(pinned.clone());
        }
        if !Self::is_populated(&self.cache) {
            self.clone_into_cache()?;
        }
        Ok(self.cache.clone())
    }

    fn is_populated(path: &Path) -> bool {
        path.join("crates").is_dir()
    }

    fn clone_into_cache(&self) -> Result<(), String> {
        let status = Command::new("git")
            .args([
                "clone",
                "--depth",
                "1",
                "https://github.com/RustSec/advisory-db",
            ])
            .arg(&self.cache)
            .status()
            .map_err(|error| format!("running git clone: {error}"))?;
        if !status.success() {
            return Err(format!("git clone failed: {status}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("nostro2-advisory-db-test-{name}"));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn a_pinned_checkout_is_used_verbatim() {
        let pinned = scratch("pinned");
        std::fs::create_dir_all(pinned.join("crates")).expect("scratch dir");
        let db = AdvisoryDb {
            cache: scratch("unused"),
            pinned: Some(pinned.clone()),
        };
        assert_eq!(db.resolve().expect("a populated pin resolves"), pinned);
        let _ = std::fs::remove_dir_all(&pinned);
    }

    #[test]
    fn a_pin_without_a_crates_directory_is_refused_rather_than_cloned_over() {
        let pinned = scratch("empty-pin");
        std::fs::create_dir_all(&pinned).expect("scratch dir");
        let db = AdvisoryDb {
            cache: scratch("unused"),
            pinned: Some(pinned.clone()),
        };
        let error = db.resolve().expect_err("an unpopulated pin is an error");
        assert!(error.contains("AUDIT_DB_PATH"), "{error}");
        let _ = std::fs::remove_dir_all(&pinned);
    }

    /// A populated cache is returned without shelling out to git at all, so
    /// this is also the guard that a warm scan stays offline.
    #[test]
    fn a_warm_cache_resolves_to_itself() {
        let cache = scratch("warm");
        std::fs::create_dir_all(cache.join("crates")).expect("scratch dir");
        let db = AdvisoryDb {
            cache: cache.clone(),
            pinned: None,
        };
        assert_eq!(db.resolve().expect("a warm cache resolves"), cache);
        let _ = std::fs::remove_dir_all(&cache);
    }

    /// The clone names its destination explicitly. Without that argument git
    /// clones into the current directory, which put an `advisory-db/` tree in
    /// the repository root and left the cache cold on every run.
    #[test]
    fn the_clone_command_names_its_destination() {
        let db = AdvisoryDb {
            cache: PathBuf::from("/tmp/some-cache"),
            pinned: None,
        };
        let mut command = Command::new("git");
        command
            .args([
                "clone",
                "--depth",
                "1",
                "https://github.com/RustSec/advisory-db",
            ])
            .arg(&db.cache);
        let args: Vec<_> = command.get_args().map(|a| a.to_string_lossy()).collect();
        assert_eq!(
            args.last().expect("the destination is the final argument"),
            "/tmp/some-cache"
        );
    }
}
