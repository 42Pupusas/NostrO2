//! Debug redaction primitives for secret-bearing protocol state.
//!
//! Deriving `Debug` on a type that owns key material makes every log line,
//! `dbg!`, panic message, and error report a potential key-disclosure
//! channel. The types in this module are the placeholders that hand-written
//! `Debug` impls substitute for the real values.

/// Stands in for a single secret value.
pub struct Secret;

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Stands in for an optional secret, preserving only whether one is present.
pub struct OptionalSecret(pub bool);

impl OptionalSecret {
    const fn present(&self) -> bool {
        self.0
    }
}

impl std::fmt::Debug for OptionalSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.present() {
            f.write_str("Some(<redacted>)")
        } else {
            f.write_str("None")
        }
    }
}

/// Stands in for a collection of secrets, preserving only its size.
pub struct SecretCount(pub usize);

impl SecretCount {
    const fn len(&self) -> usize {
        self.0
    }
}

impl std::fmt::Debug for SecretCount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} redacted>", self.len())
    }
}

/// Stands in for recovered plaintext, preserving only its length.
pub struct Plaintext(pub usize);

impl Plaintext {
    const fn len(&self) -> usize {
        self.0
    }
}

impl std::fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} redacted bytes>", self.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_never_renders_a_value() {
        assert_eq!(format!("{Secret:?}"), "<redacted>");
    }

    #[test]
    fn an_optional_secret_reveals_only_presence() {
        assert_eq!(format!("{:?}", OptionalSecret(true)), "Some(<redacted>)");
        assert_eq!(format!("{:?}", OptionalSecret(false)), "None");
    }

    #[test]
    fn a_secret_count_reveals_only_size() {
        assert_eq!(format!("{:?}", SecretCount(3)), "<3 redacted>");
    }

    #[test]
    fn plaintext_reveals_only_length() {
        assert_eq!(format!("{:?}", Plaintext(11)), "<11 redacted bytes>");
    }
}
