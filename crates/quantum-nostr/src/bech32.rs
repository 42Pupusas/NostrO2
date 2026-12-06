use nostro2_traits::bech32::Bech32Crypto;
use zeroize::Zeroizing;

use crate::QuantumError;

/// NIP-19-style bech32 encoding for SLH-DSA keys.
///
/// The prefixes differ from `npub`/`nsec` so a post-quantum key is never
/// mistaken for a secp256k1 one: both public keys are 32 bytes, so the
/// prefix is the only thing that tells them apart.
pub struct QuantumBech32;

impl QuantumBech32 {
    pub const PUBKEY_HRP: &'static str = "pqnpub";
    pub const SECRET_HRP: &'static str = "pqnsec";

    /// Encode a public key as `pqnpub1…`.
    #[must_use]
    pub fn encode_pubkey(pubkey: &[u8]) -> String {
        Bech32Crypto::encode(Self::PUBKEY_HRP, pubkey)
            .unwrap_or_else(|_| unreachable!("HRP is a valid constant"))
    }

    /// Encode a secret key as `pqnsec1…`.
    #[must_use]
    pub fn encode_secret(secret: &[u8]) -> Zeroizing<String> {
        Zeroizing::new(
            Bech32Crypto::encode(Self::SECRET_HRP, secret)
                .unwrap_or_else(|_| unreachable!("HRP is a valid constant")),
        )
    }

    /// Decode a bech32 string whose prefix must be `expected` and whose
    /// payload must be exactly `N` bytes.
    ///
    /// # Errors
    /// Returns [`QuantumError::Bech32`] for malformed input,
    /// [`QuantumError::UnexpectedPrefix`] for any other prefix, and
    /// [`QuantumError::InvalidKeyLength`] if the payload is not `N` bytes.
    pub fn decode<const N: usize>(
        expected: &'static str,
        s: &str,
    ) -> Result<Zeroizing<[u8; N]>, QuantumError> {
        let (hrp, data) = Bech32Crypto::decode(s)?;
        let data = Zeroizing::new(data);
        if hrp != expected {
            return Err(QuantumError::UnexpectedPrefix {
                expected,
                found: hrp,
            });
        }
        if data.len() != N {
            return Err(QuantumError::InvalidKeyLength {
                expected: N,
                found: data.len(),
            });
        }
        let mut out = Zeroizing::new([0_u8; N]);
        out.copy_from_slice(&data);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_with_matching_prefix_and_length() {
        let npub = QuantumBech32::encode_pubkey(&[7; 32]);
        assert!(npub.starts_with("pqnpub1"));
        let back = QuantumBech32::decode::<32>(QuantumBech32::PUBKEY_HRP, &npub).unwrap();
        assert_eq!(*back, [7; 32]);
    }

    #[test]
    fn rejects_classic_and_swapped_prefix() {
        let classic = Bech32Crypto::encode("npub", &[1; 32]).unwrap();
        assert!(matches!(
            QuantumBech32::decode::<32>(QuantumBech32::PUBKEY_HRP, &classic),
            Err(QuantumError::UnexpectedPrefix { .. })
        ));
        let npub = QuantumBech32::encode_pubkey(&[1; 32]);
        assert!(matches!(
            QuantumBech32::decode::<32>(QuantumBech32::SECRET_HRP, &npub),
            Err(QuantumError::UnexpectedPrefix { .. })
        ));
    }

    #[test]
    fn rejects_wrong_payload_length() {
        let short = QuantumBech32::encode_secret(&[1; 32]);
        assert!(matches!(
            QuantumBech32::decode::<64>(QuantumBech32::SECRET_HRP, &short),
            Err(QuantumError::InvalidKeyLength {
                expected: 64,
                found: 32
            })
        ));
    }

    #[test]
    fn rejects_corrupted_checksum() {
        let mut npub = QuantumBech32::encode_pubkey(&[1; 32]);
        let last = npub.pop().unwrap();
        npub.push(if last == 'q' { 'p' } else { 'q' });
        assert!(matches!(
            QuantumBech32::decode::<32>(QuantumBech32::PUBKEY_HRP, &npub),
            Err(QuantumError::Bech32(_))
        ));
    }
}
