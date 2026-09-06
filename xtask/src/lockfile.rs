//! `Cargo.lock` reading: the package/version pairs a scan matches against.

/// One locked dependency.
#[derive(Debug, Clone, PartialEq)]
pub struct LockedPackage {
    pub name: String,
    pub version: semver::Version,
}

impl LockedPackage {
    fn parse(name: String, version: &str) -> Result<Self, String> {
        let version = semver::Version::parse(version)
            .map_err(|e| format!("{name}: unparsable version {version:?}: {e}"))?;
        Ok(Self { name, version })
    }
}

/// Every `name = …` / `version = …` pair in the lockfile, in file order.
///
/// Only pairs inside a `[[package]]` block count: the file's top-level
/// `version = 4` names the lockfile format, not a package.
pub fn packages(lock_text: &str) -> Result<Vec<LockedPackage>, String> {
    let mut found = Vec::new();
    let mut name: Option<String> = None;
    let mut in_package = false;
    for (index, line) in lock_text.lines().enumerate() {
        let line = line.trim();
        if line == "[[package]]" {
            in_package = true;
            name = None;
            continue;
        }
        if line.starts_with('[') {
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        match line.strip_prefix("name = ") {
            Some(rest) => name = Some(strip(rest)),
            None => {
                if let Some(rest) = line.strip_prefix("version = ") {
                    let Some(package_name) = name.take() else {
                        return Err(format!("line {}: version before name", index + 1));
                    };
                    found.push(LockedPackage::parse(package_name, &strip(rest))?);
                }
            }
        }
    }
    Ok(found)
}

fn strip(raw: &str) -> String {
    let raw = raw.trim();
    raw.strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .unwrap_or(raw)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = "\
version = 4

[[package]]
name = \"aead\"
version = \"0.5.2\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"
dependencies = [
 \"crypto-common 0.1.7\",
]

[[package]]
name = \"rustls\"
version = \"0.23.43\"
";

    #[test]
    fn reads_name_version_pairs() {
        let found = packages(LOCK).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].name, "aead");
        assert_eq!(found[0].version, "0.5.2".parse().unwrap());
        assert_eq!(found[1].name, "rustls");
        assert_eq!(found[1].version, "0.23.43".parse().unwrap());
    }

    #[test]
    fn interleaved_dependency_lines_do_not_confuse_it() {
        let found = packages(LOCK).unwrap();
        assert_eq!(found[0].version, "0.5.2".parse().unwrap());
    }

    #[test]
    fn a_version_before_a_name_is_an_error() {
        let error = packages("[[package]]\nversion = \"1.0.0\"\n").unwrap_err();
        assert!(error.contains("version before name"), "{error}");
    }

    #[test]
    fn an_unparsable_version_names_the_package() {
        let error = packages("[[package]]\nname = \"x\"\nversion = \"not-semver\"\n").unwrap_err();
        assert!(error.contains("x"), "{error}");
    }
}
