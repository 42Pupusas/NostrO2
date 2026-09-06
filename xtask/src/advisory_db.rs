//! Locating (or fetching) the RustSec advisory database.

use std::path::PathBuf;
use std::process::Command;

/// The advisory database checkout to scan against.
///
/// `AUDIT_DB_PATH` wins when set, so a scan can be pinned to a reviewed
/// vintage; otherwise the shared cache under the system temp directory is
/// cloned on first use and reused after.
pub fn database() -> Result<PathBuf, String> {
    if let Ok(pinned) = std::env::var("AUDIT_DB_PATH") {
        let path = PathBuf::from(pinned);
        if !path.join("crates").is_dir() {
            return Err(format!(
                "AUDIT_DB_PATH ({}) has no crates/ directory",
                path.display()
            ));
        }
        return Ok(path);
    }
    let cache = std::env::temp_dir().join("rustsec-advisory-db");
    if !cache.join("crates").is_dir() {
        let status = Command::new("git")
            .args([
                "clone",
                "--depth",
                "1",
                "https://github.com/RustSec/advisory-db",
            ])
            .status()
            .map_err(|error| format!("running git clone: {error}"))?;
        if !status.success() {
            return Err(format!("git clone failed: {status}"));
        }
    }
    Ok(cache)
}
