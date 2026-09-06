//! Minimal TOML reader for RustSec advisory front matter.
//!
//! The advisory database uses a modest, drifting slice of TOML: tables whose
//! values are strings, dates, booleans, or string arrays — including arrays
//! spanning multiple lines — plus `[affected…]` sub-tables whose keys are
//! quoted function paths. The `affected` tables refine *which functions* are
//! vulnerable, which a package/version match does not use, so they are
//! consumed but not stored. What the parser must never do is silently accept
//! an advisory it half-understood, so anything outside these shapes is an
//! error naming the line.

use std::collections::BTreeMap;

/// Parsed front matter: table name → key → raw value text.
///
/// Values keep their source spelling (`"quoted"` or array text); the typed
/// accessors strip it.
#[derive(Debug, Default, PartialEq)]
pub struct FrontMatter {
    tables: BTreeMap<String, BTreeMap<String, String>>,
}

impl FrontMatter {
    /// Parse the TOML document.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut tables: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut current = String::new();
        // `ignoring` marks an `[affected…]` table: lines there are consumed
        // for array bookkeeping but never stored or key-checked.
        let mut ignoring = false;
        // A value whose `[` is not yet closed accumulates here as
        // `(key, text so far)`, in the current table — unless it is in an
        // ignored table, in which case only the bracket depth is tracked.
        let mut pending: Option<(String, String)> = None;
        let mut skip_depth = 0usize;

        for (index, raw_line) in text.lines().enumerate() {
            let fail = |message: String| format!("line {}: {message}", index + 1);
            let line = strip_comment(raw_line.trim());
            if line.is_empty() {
                continue;
            }
            if let Some((key, accumulated)) = pending.as_mut() {
                let joined = format!("{accumulated} {line}");
                if unbalanced(&joined) {
                    *accumulated = joined;
                    continue;
                }
                let (table, key) = (current.clone(), std::mem::take(key));
                tables
                    .entry(table)
                    .or_default()
                    .insert(key, joined.trim().to_owned());
                pending = None;
                continue;
            }
            if let Some(name) = line
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            {
                current = name.trim().to_owned();
                ignoring = current.starts_with("affected");
                skip_depth = 0;
                tables.entry(current.clone()).or_default();
                continue;
            }
            if skip_depth > 0 {
                skip_depth = skip_depth.saturating_add_signed(depth_delta(line) as isize);
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(fail(format!("not a key = value pair: {line:?}")));
            };
            let key = key.trim();
            if ignoring {
                // Sub-tables under [affected] refine which functions are
                // vulnerable; their quoted keys and arrays are not stored.
                if unbalanced(value) {
                    skip_depth = depth_after(value);
                }
                continue;
            }
            if key.is_empty()
                || !key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                return Err(fail(format!("bad key {key:?}")));
            }
            if unbalanced(value) {
                pending = Some((key.to_owned(), value.trim().to_owned()));
                continue;
            }
            tables
                .entry(current.clone())
                .or_default()
                .insert(key.to_owned(), value.trim().to_owned());
        }
        if pending.is_some() || skip_depth > 0 {
            return Err("unterminated array at end of document".into());
        }
        Ok(Self { tables })
    }

    /// The string value of `key` in `table`, quotes stripped.
    pub fn string(&self, table: &str, key: &str) -> Option<String> {
        let raw = self.tables.get(table)?.get(key)?;
        Some(strip_quotes(raw))
    }

    /// The array-of-strings value of `key` in `table`.
    ///
    /// An empty array and a missing key both read as empty, which is how the
    /// advisories themselves treat them (`unaffected = []` is common).
    pub fn strings(&self, table: &str, key: &str) -> Vec<String> {
        let Some(raw) = self.tables.get(table).and_then(|t| t.get(key)) else {
            return Vec::new();
        };
        let inner = raw
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or_else(|| {
                debug_assert!(false, "not an array literal: {raw:?}");
                raw
            });
        split_outside_quotes(inner)
            .into_iter()
            .map(|item| strip_quotes(item.trim()))
            .filter(|item| !item.is_empty())
            .collect()
    }
}

/// Brackets still open in `text`, ignoring quoted spans.
fn unbalanced(text: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for character in text.chars() {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes {
            if character == '[' {
                depth += 1;
            } else if character == ']' {
                depth = depth.saturating_sub(1);
            }
        }
    }
    depth > 0
}

/// Net bracket change across `text`, ignoring quoted spans: `[` scores +1,
/// `]` scores -1.
fn depth_delta(text: &str) -> i32 {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut depth = 0i32;
    for character in text.chars() {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes {
            if character == '[' {
                depth += 1;
            } else if character == ']' {
                depth -= 1;
            }
        }
    }
    depth
}

/// Bracket depth once `text` is consumed, used when an ignored table's
/// multi-line array starts.
fn depth_after(text: &str) -> usize {
    usize::try_from(depth_delta(text).max(0)).unwrap_or(0)
}

/// Drop a trailing `# comment` that sits outside quotes.
fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            in_quotes = !in_quotes;
        } else if character == '#' && !in_quotes {
            return line[..index].trim_end();
        }
    }
    line
}

/// Split on commas that are outside double-quoted strings, so a version
/// requirement containing a comma (`">= 0.23, < 0.23.13"`) stays whole.
fn split_outside_quotes(text: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for character in text.chars() {
        if escaped {
            current.push(character);
            escaped = false;
        } else if character == '\\' {
            current.push(character);
            escaped = true;
        } else if character == '"' {
            in_quotes = !in_quotes;
            current.push(character);
        } else if character == ',' && !in_quotes {
            items.push(std::mem::take(&mut current));
        } else {
            current.push(character);
        }
    }
    items.push(current);
    items
}

fn strip_quotes(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        value[1..value.len() - 1].to_owned()
    } else {
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[advisory]
id = "RUSTSEC-2024-0399"
package = "rustls"
date = "2024-11-22"
categories = ["denial-of-service"]
aliases = ["CVE-2024-11738"]

[versions]
patched = [">= 0.23.18", ">= 0.24"]
unaffected = [">= 0.23, < 0.23.13", "< 0.23"]
"#;

    #[test]
    fn reads_tables_keys_and_arrays() {
        let front = FrontMatter::parse(SAMPLE).unwrap();
        assert_eq!(
            front.string("advisory", "id"),
            Some("RUSTSEC-2024-0399".into())
        );
        assert_eq!(front.string("advisory", "package"), Some("rustls".into()));
        assert_eq!(front.string("advisory", "date"), Some("2024-11-22".into()));
        assert_eq!(front.strings("advisory", "aliases"), vec!["CVE-2024-11738"]);
        assert_eq!(
            front.strings("versions", "patched"),
            vec![">= 0.23.18", ">= 0.24"]
        );
        assert_eq!(
            front.strings("versions", "unaffected"),
            vec![">= 0.23, < 0.23.13", "< 0.23"]
        );
    }

    #[test]
    fn hyphenated_keys_and_booleans_are_accepted() {
        let front = FrontMatter::parse("[advisory]\nid = \"X\"\nexpect-deleted = true\n").unwrap();
        assert_eq!(front.string("advisory", "id"), Some("X".into()));
        assert_eq!(
            front.string("advisory", "expect-deleted"),
            Some("true".into())
        );
    }

    #[test]
    fn multi_line_arrays_are_joined() {
        let text = "[advisory]\nid = \"X\"\naliases = [\n \"CVE-1\",\n \"GHSA-2\",\n]\n";
        let front = FrontMatter::parse(text).unwrap();
        assert_eq!(
            front.strings("advisory", "aliases"),
            vec!["CVE-1", "GHSA-2"]
        );
    }

    #[test]
    fn comments_inside_a_multi_line_array_are_skipped() {
        let text = "[advisory]\nid = \"X\"\nkeywords = [\n # a note\n \"segfault\",\n]\n";
        let front = FrontMatter::parse(text).unwrap();
        assert_eq!(front.strings("advisory", "keywords"), vec!["segfault"]);
    }

    #[test]
    fn affected_tables_are_consumed_without_being_stored() {
        let text = concat!(
            "[advisory]\nid = \"X\"\npackage = \"aes-gcm\"\n\n",
            "[affected.functions]\n",
            "\"aes_gcm::AeadInPlace::decrypt_in_place_detached\" = [\">= 0.10.0, < 0.10.3\"]\n\n",
            "[affected]\nos = [\n \"linux\",\n \"redox\",\n]\n\n",
            "[versions]\npatched = [\">= 0.10.3\"]\n"
        );
        let front = FrontMatter::parse(text).unwrap();
        assert_eq!(front.string("advisory", "package"), Some("aes-gcm".into()));
        assert_eq!(front.strings("versions", "patched"), vec![">= 0.10.3"]);
        assert!(front.strings("affected", "os").is_empty());
    }

    #[test]
    fn missing_keys_read_as_empty_or_none() {
        let front = FrontMatter::parse(SAMPLE).unwrap();
        assert_eq!(front.string("advisory", "nonexistent"), None);
        assert!(front.strings("versions", "nonexistent").is_empty());
        assert!(front.strings("nonexistent", "patched").is_empty());
    }

    #[test]
    fn an_empty_array_reads_as_empty() {
        let front = FrontMatter::parse("[versions]\npatched = []\n").unwrap();
        assert!(front.strings("versions", "patched").is_empty());
    }

    #[test]
    fn trailing_comments_after_a_value_are_dropped() {
        let front = FrontMatter::parse("[versions]\npatched = [] # it's fixed later\n").unwrap();
        assert!(front.strings("versions", "patched").is_empty());
        let front = FrontMatter::parse("[advisory]\nid = \"X\" # why not\n").unwrap();
        assert_eq!(front.string("advisory", "id"), Some("X".into()));
    }

    #[test]
    fn a_line_that_is_not_a_pair_is_an_error() {
        let error = FrontMatter::parse("just some prose\n").unwrap_err();
        assert!(error.contains("line 1"), "{error}");
    }

    #[test]
    fn an_unterminated_array_is_an_error() {
        let error =
            FrontMatter::parse("[advisory]\nid = \"X\"\naliases = [\n \"CVE-1\",\n").unwrap_err();
        assert!(error.contains("unterminated"), "{error}");
    }

    #[test]
    fn comments_and_blanks_are_skipped() {
        let front = FrontMatter::parse("# note\n\n[advisory]\n# more\nid = \"X\"\n").unwrap();
        assert_eq!(front.string("advisory", "id"), Some("X".into()));
    }
}
