//! The shape of a NIP-44 v2 payload, checked once.
//!
//! A v2 payload is `version(1) ‖ nonce(32) ‖ ciphertext(≥34) ‖ mac(32)`. Every
//! decrypt path must agree on three things before touching key material: the
//! encoded input is small enough to decode, the decoded frame is within the
//! legal size range, and the version byte is one this code implements.
//!
//! Those checks used to be spelled out separately per call site, and the
//! NIP-104 ratchet's path omitted two of them — it decoded base64 with no
//! ceiling and accepted any version byte. [`Nip44Payload`] exists so there is
//! one place that decides, and no way to reach the fields without passing it.

use crate::nip_44::{MAX_PAYLOAD_B64, Nip44Error, VERSION_V2};
use base64::engine::{Engine as _, general_purpose};
use zeroize::Zeroize as _;

/// Smallest legal decoded v2 payload: version + nonce + minimum padded
/// ciphertext + mac.
const MIN_DECODED: usize = 99;

/// Largest legal decoded v2 payload.
const MAX_DECODED: usize = 65603;

/// A decoded v2 payload whose frame has been validated.
///
/// Holding one is the proof that the length and version checks ran.
pub struct Nip44Payload(zeroize::Zeroizing<Vec<u8>>);

impl Nip44Payload {
    /// Decode and validate an untrusted base64 payload.
    ///
    /// The encoded length is bounded *before* decoding, so an oversized input
    /// costs a comparison rather than an allocation proportional to its size.
    ///
    /// # Errors
    /// - [`Nip44Error::UnknownVersion`]: the reserved `#` flag, or a version
    ///   byte other than [`VERSION_V2`].
    /// - [`Nip44Error::InvalidLength`]: empty, or outside the legal size range
    ///   before or after decoding.
    /// - [`Nip44Error::Base64DecodingError`]: not valid base64.
    pub fn decode(payload: &str) -> Result<Self, Nip44Error> {
        if payload.as_bytes().first() == Some(&b'#') {
            return Err(Nip44Error::UnknownVersion(b'#'));
        }
        if payload.is_empty() || payload.len() > MAX_PAYLOAD_B64 {
            return Err(Nip44Error::InvalidLength);
        }
        Self::from_bytes(zeroize::Zeroizing::new(
            general_purpose::STANDARD.decode(payload)?,
        ))
    }

    /// Validate an already-decoded payload.
    ///
    /// # Errors
    /// As [`Self::decode`], minus the base64 and `#`-flag cases.
    pub fn from_bytes(bytes: zeroize::Zeroizing<Vec<u8>>) -> Result<Self, Nip44Error> {
        if !(MIN_DECODED..=MAX_DECODED).contains(&bytes.len()) {
            return Err(Nip44Error::InvalidLength);
        }
        let version = bytes[0];
        if version != VERSION_V2 {
            return Err(Nip44Error::UnknownVersion(version));
        }
        Ok(Self(bytes))
    }

    /// The 32-byte nonce, which is also the MAC's associated data.
    #[must_use]
    pub fn nonce(&self) -> [u8; 32] {
        let mut nonce = [0_u8; 32];
        nonce.copy_from_slice(&self.0[1..33]);
        nonce
    }

    /// The ciphertext, between the nonce and the trailing MAC.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.0[33..self.0.len() - 32]
    }

    /// The trailing 32-byte MAC.
    #[must_use]
    pub fn mac(&self) -> &[u8] {
        &self.0[self.0.len() - 32..]
    }
}

/// The payload is key-adjacent material; a render must not spill it.
impl std::fmt::Debug for Nip44Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nip44Payload")
            .field("len", &self.0.len())
            .finish()
    }
}

impl Drop for Nip44Payload {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(version: u8, len: usize) -> zeroize::Zeroizing<Vec<u8>> {
        let mut bytes = vec![0_u8; len];
        bytes[0] = version;
        zeroize::Zeroizing::new(bytes)
    }

    /// The NIP-104 ratchet path accepted any version byte, so a payload
    /// relabelled from 0x02 to 0x09 still decrypted. Version is part of the
    /// frame's validity, not a field to ignore.
    #[test]
    fn a_foreign_version_byte_is_refused() {
        assert!(matches!(
            Nip44Payload::from_bytes(frame(0x09, MIN_DECODED)),
            Err(Nip44Error::UnknownVersion(0x09))
        ));
        assert!(matches!(
            Nip44Payload::from_bytes(frame(0x31, MIN_DECODED)),
            Err(Nip44Error::UnknownVersion(0x31))
        ));
        assert!(Nip44Payload::from_bytes(frame(VERSION_V2, MIN_DECODED)).is_ok());
    }

    #[test]
    fn a_frame_outside_the_legal_range_is_refused() {
        assert!(matches!(
            Nip44Payload::from_bytes(frame(VERSION_V2, MIN_DECODED - 1)),
            Err(Nip44Error::InvalidLength)
        ));
        assert!(matches!(
            Nip44Payload::from_bytes(frame(VERSION_V2, MAX_DECODED + 1)),
            Err(Nip44Error::InvalidLength)
        ));
        assert!(Nip44Payload::from_bytes(frame(VERSION_V2, MAX_DECODED)).is_ok());
    }

    /// An oversized input is rejected on its encoded length, before it can
    /// make us allocate a decode buffer to match.
    #[test]
    fn an_oversized_encoded_payload_is_refused_before_decoding() {
        let huge = "A".repeat(MAX_PAYLOAD_B64 + 1);
        assert!(matches!(
            Nip44Payload::decode(&huge),
            Err(Nip44Error::InvalidLength)
        ));
        assert!(matches!(
            Nip44Payload::decode(""),
            Err(Nip44Error::InvalidLength)
        ));
    }

    #[test]
    fn the_reserved_flag_and_bad_base64_are_reported_apart() {
        assert!(matches!(
            Nip44Payload::decode("#whatever"),
            Err(Nip44Error::UnknownVersion(b'#'))
        ));
        assert!(matches!(
            Nip44Payload::decode("!!!not base64!!!"),
            Err(Nip44Error::Base64DecodingError(_))
        ));
    }

    /// The frame splits where the spec says it does, and the pieces cover the
    /// whole payload without overlapping.
    #[test]
    fn the_frame_splits_into_nonce_ciphertext_and_mac() {
        let mut bytes = vec![0_u8; MIN_DECODED];
        bytes[0] = VERSION_V2;
        for (i, b) in bytes.iter_mut().enumerate().skip(1) {
            *b = u8::try_from(i % 251).unwrap();
        }
        let expected = bytes.clone();
        let payload = Nip44Payload::from_bytes(zeroize::Zeroizing::new(bytes)).unwrap();

        assert_eq!(payload.nonce().as_slice(), &expected[1..33]);
        assert_eq!(payload.ciphertext(), &expected[33..MIN_DECODED - 32]);
        assert_eq!(payload.mac(), &expected[MIN_DECODED - 32..]);
        assert_eq!(payload.mac().len(), 32);
        assert_eq!(
            1 + payload.nonce().len() + payload.ciphertext().len() + payload.mac().len(),
            MIN_DECODED
        );
    }

    #[test]
    fn debug_reveals_only_the_length() {
        let payload = Nip44Payload::from_bytes(frame(VERSION_V2, MIN_DECODED)).unwrap();
        let rendered = format!("{payload:?}");
        assert!(rendered.contains("len"));
        assert!(rendered.contains(&MIN_DECODED.to_string()));
    }
}
