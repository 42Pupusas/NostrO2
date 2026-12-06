use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use nostro2::NostrNote;
use nostro2_traits::hex::Hexable as _;
use slh_dsa::SigningKey;
use zeroize::{Zeroize as _, Zeroizing};

use crate::{Params, QuantumBech32, QuantumError};

/// An in-process SLH-DSA-SHA2-128s keypair.
#[derive(Clone)]
pub struct QuantumKeypair {
    inner: SigningKey<Params>,
}

impl std::fmt::Debug for QuantumKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("QuantumKeypair").finish_non_exhaustive()
    }
}

impl QuantumKeypair {
    pub const PUBKEY_LEN: usize = 32;
    pub const SECRET_LEN: usize = 64;
    pub const SIGNATURE_LEN: usize = 7856;
    /// FIPS 205 context string; keeps these signatures from being valid in
    /// any other protocol that uses the same key.
    pub const CONTEXT: &'static [u8] = b"nostr";
    const RANDOMIZER_LEN: usize = 16;

    /// Generate a fresh keypair from the system RNG.
    ///
    /// # Panics
    /// Panics if the system RNG fails.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            inner: SigningKey::new(&mut UnwrapErr(SysRng)),
        }
    }

    /// Rebuild a keypair from the bytes returned by [`Self::secret_bytes`].
    ///
    /// # Errors
    /// Returns [`QuantumError::InvalidSecretKey`] if the bytes cannot be parsed.
    pub fn from_secret_bytes(bytes: &[u8; Self::SECRET_LEN]) -> Result<Self, QuantumError> {
        SigningKey::try_from(bytes.as_slice())
            .map(|inner| Self { inner })
            .map_err(|_| QuantumError::InvalidSecretKey)
    }

    /// The secret key: `sk_seed || sk_prf || pk_seed || pk_root`.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; Self::SECRET_LEN]> {
        let mut raw = self.inner.to_bytes();
        let mut out = Zeroizing::new([0_u8; Self::SECRET_LEN]);
        out.copy_from_slice(&raw);
        raw.zeroize();
        out
    }

    /// Parse a `pqnsec1…` string.
    ///
    /// # Errors
    /// See [`QuantumBech32::decode`]; also [`QuantumError::InvalidSecretKey`].
    pub fn from_nsec(nsec: &str) -> Result<Self, QuantumError> {
        let bytes = QuantumBech32::decode::<{ Self::SECRET_LEN }>(QuantumBech32::SECRET_HRP, nsec)?;
        Self::from_secret_bytes(&bytes)
    }

    /// Decode a `pqnpub1…` string to the raw public key.
    ///
    /// # Errors
    /// See [`QuantumBech32::decode`].
    pub fn pubkey_from_npub(npub: &str) -> Result<[u8; Self::PUBKEY_LEN], QuantumError> {
        QuantumBech32::decode::<{ Self::PUBKEY_LEN }>(QuantumBech32::PUBKEY_HRP, npub).map(|b| *b)
    }

    /// The secret key as `pqnsec1…`.
    #[must_use]
    pub fn to_nsec(&self) -> Zeroizing<String> {
        QuantumBech32::encode_secret(&*self.secret_bytes())
    }

    /// The public key as `pqnpub1…`.
    #[must_use]
    pub fn to_npub(&self) -> String {
        QuantumBech32::encode_pubkey(&self.pubkey_bytes())
    }

    #[must_use]
    pub fn pubkey_bytes(&self) -> [u8; Self::PUBKEY_LEN] {
        let mut out = [0_u8; Self::PUBKEY_LEN];
        out.copy_from_slice(&self.inner.as_ref().to_bytes());
        out
    }

    /// The public key as 64 lowercase hex characters.
    #[must_use]
    pub fn public_key(&self) -> String {
        self.pubkey_bytes().to_hex()
    }

    /// Sign a 32-byte event id. Signing is hedged: fresh randomness is mixed
    /// in, so the same id gives a different signature each time.
    ///
    /// # Errors
    /// Returns [`QuantumError::Rng`] if the system RNG fails.
    pub fn sign_prehash(&self, id: &[u8; 32]) -> Result<Vec<u8>, QuantumError> {
        let mut randomizer = [0_u8; Self::RANDOMIZER_LEN];
        getrandom::fill(&mut randomizer)?;
        let sig = self
            .inner
            .try_sign_with_context(id, Self::CONTEXT, Some(&randomizer))
            .unwrap_or_else(|_| unreachable!("context is shorter than 256 bytes"));
        Ok(sig.to_bytes().to_vec())
    }

    /// Set the note's pubkey, compute its id, and attach the signature.
    ///
    /// # Errors
    /// Returns [`QuantumError::Rng`] if the system RNG fails.
    pub fn sign_note(&self, note: &mut NostrNote) -> Result<(), QuantumError> {
        note.pubkey = self.public_key();
        let id = note.serialize_id_raw();
        note.sig = Some(self.sign_prehash(&id)?.to_hex());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_round_trip() {
        let kp = QuantumKeypair::generate();
        let back = QuantumKeypair::from_secret_bytes(&kp.secret_bytes()).unwrap();
        assert_eq!(kp.pubkey_bytes(), back.pubkey_bytes());
        assert_eq!(*kp.secret_bytes(), *back.secret_bytes());
    }

    #[test]
    fn nsec_round_trip() {
        let kp = QuantumKeypair::generate();
        let nsec = kp.to_nsec();
        assert!(nsec.starts_with("pqnsec1"));
        let back = QuantumKeypair::from_nsec(&nsec).unwrap();
        assert_eq!(*kp.secret_bytes(), *back.secret_bytes());
    }

    #[test]
    fn npub_decodes_to_pubkey() {
        let kp = QuantumKeypair::generate();
        let npub = kp.to_npub();
        assert!(npub.starts_with("pqnpub1"));
        assert_eq!(
            QuantumKeypair::pubkey_from_npub(&npub).unwrap(),
            kp.pubkey_bytes()
        );
        assert!(QuantumKeypair::from_nsec(&npub).is_err());
    }

    #[test]
    fn public_key_is_64_hex_chars() {
        assert_eq!(QuantumKeypair::generate().public_key().len(), 64);
    }

    #[test]
    fn signature_has_expected_length() {
        let sig = QuantumKeypair::generate().sign_prehash(&[7; 32]).unwrap();
        assert_eq!(sig.len(), QuantumKeypair::SIGNATURE_LEN);
    }
}
