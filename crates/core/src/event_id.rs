//! Canonical event identity.
//!
//! An event id names 32 bytes. Its hex spelling does not: `AB…` and `ab…`
//! decode to the same id and both pass [`crate::NostrEvent::verify`], because
//! the id text is not part of the canonical preimage. Anything that treats an
//! id as an identity — replay sets, deduplication caches, storage keys — must
//! therefore key on the bytes, or two spellings of one event count as two.

use nostro2_traits::hex::{FromHex as _, HexError, Hexable as _};

/// Why a string is not a valid event id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NostrEventIdError {
    /// Not [`NostrEventId::HEX_LEN`] characters long.
    BadLength(usize),
    /// Not hexadecimal.
    BadHex(HexError),
}

impl std::fmt::Display for NostrEventIdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadLength(n) => write!(
                f,
                "an event id is {} hex characters, got {n}",
                NostrEventId::HEX_LEN
            ),
            Self::BadHex(e) => write!(f, "event id is not hex: {e}"),
        }
    }
}

impl std::error::Error for NostrEventIdError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::BadHex(e) => Some(e),
            Self::BadLength(_) => None,
        }
    }
}

impl From<HexError> for NostrEventIdError {
    fn from(e: HexError) -> Self {
        Self::BadHex(e)
    }
}

/// An event id as the 32 bytes it names, independent of hex spelling.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NostrEventId([u8; 32]);

impl NostrEventId {
    /// Length of an event id's hex encoding.
    pub const HEX_LEN: usize = 64;

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub const fn into_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Parse an id from hex, accepting either case.
    ///
    /// # Errors
    /// [`NostrEventIdError`] if the input is not 64 hex characters.
    pub fn parse(hex: &str) -> Result<Self, NostrEventIdError> {
        if hex.len() != Self::HEX_LEN {
            return Err(NostrEventIdError::BadLength(hex.len()));
        }
        let mut bytes = [0_u8; 32];
        hex.decode_hex_to_slice(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Whether `hex` is the one spelling this library emits: 64 lowercase
    /// hex characters. A valid id in any other spelling is still the same id.
    #[must_use]
    pub fn is_canonical_hex(hex: &str) -> bool {
        hex.len() == Self::HEX_LEN
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    /// The canonical spelling of `hex`, borrowing when it already is one.
    ///
    /// Lets a caller keyed on strings — a cache, a storage index — collapse
    /// spellings without allocating on the common path.
    ///
    /// # Errors
    /// [`NostrEventIdError`] if the input is not a valid id.
    pub fn normalize(hex: &str) -> Result<std::borrow::Cow<'_, str>, NostrEventIdError> {
        if Self::is_canonical_hex(hex) {
            return Ok(std::borrow::Cow::Borrowed(hex));
        }
        Ok(std::borrow::Cow::Owned(Self::parse(hex)?.to_string()))
    }
}

impl std::fmt::Display for NostrEventId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.to_hex())
    }
}

impl std::fmt::Debug for NostrEventId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NostrEventId({})", self.0.to_hex())
    }
}

impl std::str::FromStr for NostrEventId {
    type Err = NostrEventIdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl From<[u8; 32]> for NostrEventId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<NostrEventId> for [u8; 32] {
    fn from(id: NostrEventId) -> Self {
        id.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOWER: &str = "4f6ddf3e79731d1b7039e28feb394e41e9117c93e383d31e8b88719095c6b17d";

    /// The finding this type exists for: one event, two spellings, one id.
    #[test]
    fn case_does_not_change_identity() {
        let lower = NostrEventId::parse(LOWER).unwrap();
        let upper = NostrEventId::parse(&LOWER.to_uppercase()).unwrap();
        assert_eq!(lower, upper);
        assert_eq!(lower.as_bytes(), upper.as_bytes());

        let mut set = std::collections::BTreeSet::new();
        assert!(set.insert(lower));
        assert!(
            !set.insert(upper),
            "an uppercase spelling must not enter a set that already holds the id"
        );
    }

    #[test]
    fn display_is_always_the_canonical_spelling() {
        let id = NostrEventId::parse(&LOWER.to_uppercase()).unwrap();
        assert_eq!(id.to_string(), LOWER);
        assert!(NostrEventId::is_canonical_hex(&id.to_string()));
    }

    #[test]
    fn only_lowercase_hex_of_the_right_length_is_canonical() {
        assert!(NostrEventId::is_canonical_hex(LOWER));
        assert!(!NostrEventId::is_canonical_hex(&LOWER.to_uppercase()));
        assert!(!NostrEventId::is_canonical_hex(&LOWER[..63]));
        assert!(!NostrEventId::is_canonical_hex(""));
    }

    #[test]
    fn normalize_borrows_a_canonical_id_and_rewrites_the_rest() {
        let borrowed = NostrEventId::normalize(LOWER).unwrap();
        assert!(matches!(borrowed, std::borrow::Cow::Borrowed(_)));
        assert_eq!(borrowed, LOWER);

        let upper = LOWER.to_uppercase();
        let owned = NostrEventId::normalize(&upper).unwrap();
        assert!(matches!(owned, std::borrow::Cow::Owned(_)));
        assert_eq!(owned, LOWER);
    }

    #[test]
    fn a_malformed_id_is_refused() {
        assert!(matches!(
            NostrEventId::parse(""),
            Err(NostrEventIdError::BadLength(0))
        ));
        assert!(matches!(
            NostrEventId::parse(&LOWER[..63]),
            Err(NostrEventIdError::BadLength(63))
        ));
        let non_hex = "z".repeat(64);
        assert!(matches!(
            NostrEventId::parse(&non_hex),
            Err(NostrEventIdError::BadHex(_))
        ));
        assert!(NostrEventId::normalize(&non_hex).is_err());
    }

    #[test]
    fn bytes_round_trip_through_the_wrapper() {
        let bytes = [7_u8; 32];
        let id = NostrEventId::from_bytes(bytes);
        assert_eq!(id.into_bytes(), bytes);
        assert_eq!(NostrEventId::from(bytes), id);
        assert_eq!(<[u8; 32]>::from(id), bytes);
        assert_eq!(LOWER.parse::<NostrEventId>().unwrap().to_string(), LOWER);
    }

    #[test]
    fn error_display_and_source_cover_both_variants() {
        use std::error::Error as _;
        let length = NostrEventIdError::BadLength(3);
        let hex = NostrEventIdError::from(HexError::InvalidChar(b'z'));
        assert!(!format!("{length}").is_empty());
        assert!(!format!("{hex}").is_empty());
        assert!(length.source().is_none());
        assert!(hex.source().is_some());
    }

    #[test]
    fn debug_renders_the_hex_rather_than_the_byte_array() {
        let rendered = format!("{:?}", NostrEventId::parse(LOWER).unwrap());
        assert_eq!(rendered, format!("NostrEventId({LOWER})"));
    }
}
