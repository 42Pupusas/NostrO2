/// Errors from key handling, signing, and verification.
#[derive(Debug)]
pub enum QuantumError {
    Rng(getrandom::Error),
    Bech32(nostro2_traits::bech32::Bech32Error),
    UnexpectedPrefix {
        expected: &'static str,
        found: String,
    },
    InvalidKeyLength {
        expected: usize,
        found: usize,
    },
    InvalidSecretKey,
    InvalidPublicKey,
    MissingId,
    IdMismatch,
    MissingSignature,
    InvalidSignature,
}

impl std::fmt::Display for QuantumError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rng(e) => write!(f, "random number generator failed: {e}"),
            Self::Bech32(e) => write!(f, "bech32 decoding failed: {e}"),
            Self::UnexpectedPrefix { expected, found } => {
                write!(f, "expected bech32 prefix `{expected}`, found `{found}`")
            }
            Self::InvalidKeyLength { expected, found } => {
                write!(f, "expected a {expected}-byte key, found {found} bytes")
            }
            Self::InvalidSecretKey => f.write_str("invalid secret key"),
            Self::InvalidPublicKey => f.write_str("invalid public key"),
            Self::MissingId => f.write_str("missing or malformed id on note"),
            Self::IdMismatch => f.write_str("id does not match note content"),
            Self::MissingSignature => f.write_str("missing signature on note"),
            Self::InvalidSignature => f.write_str("invalid signature"),
        }
    }
}

impl std::error::Error for QuantumError {}

impl From<getrandom::Error> for QuantumError {
    fn from(e: getrandom::Error) -> Self {
        Self::Rng(e)
    }
}

impl From<nostro2_traits::bech32::Bech32Error> for QuantumError {
    fn from(e: nostro2_traits::bech32::Bech32Error) -> Self {
        Self::Bech32(e)
    }
}

#[cfg(test)]
mod tests {
    use super::QuantumError;

    #[test]
    fn display_is_distinct_per_variant() {
        let messages: Vec<String> = [
            QuantumError::Rng(getrandom::Error::UNSUPPORTED),
            QuantumError::Bech32(nostro2_traits::bech32::Bech32Error::InvalidChecksum),
            QuantumError::UnexpectedPrefix {
                expected: "pqnpub",
                found: "npub".into(),
            },
            QuantumError::InvalidKeyLength {
                expected: 64,
                found: 32,
            },
            QuantumError::InvalidSecretKey,
            QuantumError::InvalidPublicKey,
            QuantumError::MissingId,
            QuantumError::IdMismatch,
            QuantumError::MissingSignature,
            QuantumError::InvalidSignature,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        let unique: std::collections::HashSet<_> = messages.iter().collect();
        assert_eq!(unique.len(), messages.len());
    }
}
