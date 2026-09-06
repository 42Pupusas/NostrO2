//! Build check for the fuzz workspace.
//!
//! `fuzz/` is excluded from the workspace, so nothing in a normal `cargo
//! test` or in the feature matrix compiles it. It had been broken for some
//! time behind a path dependency that existed only on its author's machine,
//! and no green run said so. Compiling the targets is cheap and is the only
//! thing that keeps them from drifting away from the API they exercise.
//!
//! This is a build check, not a fuzzing run: finding bugs needs `cargo fuzz
//! run`, with a corpus and real time budget.

/// The excluded `fuzz/` package.
pub struct FuzzWorkspace {
    manifest: std::path::PathBuf,
    cargo: String,
}

impl Default for FuzzWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

impl FuzzWorkspace {
    pub fn new() -> Self {
        Self {
            manifest: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("fuzz")
                .join("Cargo.toml"),
            cargo: std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string()),
        }
    }

    pub fn label(&self) -> String {
        "nostro2-fuzz [targets]".to_string()
    }

    /// Type-check every fuzz target.
    pub fn check(&self) -> crate::runner::Outcome {
        let result = std::process::Command::new(&self.cargo)
            .args([
                "check",
                "--manifest-path",
                &self.manifest.to_string_lossy(),
                "--bins",
            ])
            .output();

        match result {
            Ok(output) => crate::runner::Outcome::new(
                self.label(),
                output.status.success(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                ),
            ),
            Err(e) => crate::runner::Outcome::new(
                self.label(),
                false,
                format!("could not start cargo: {e}"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manifest_path_points_at_the_fuzz_package() {
        let fuzz = FuzzWorkspace::new();
        assert!(
            fuzz.manifest.ends_with("fuzz/Cargo.toml"),
            "got {}",
            fuzz.manifest.display()
        );
        assert!(
            fuzz.manifest.exists(),
            "the fuzz manifest must exist for the check to mean anything"
        );
    }

    #[test]
    fn a_label_names_the_package() {
        assert!(FuzzWorkspace::new().label().contains("fuzz"));
    }
}
