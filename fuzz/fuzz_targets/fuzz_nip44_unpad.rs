#![no_main]
//! NIP-44 padding and length-prefix handling.
//!
//! `unpad` reads a length prefix straight out of decrypted bytes. Those bytes
//! are attacker-influenced whenever the MAC check can be satisfied, and a
//! prefix that outruns the buffer is the classic way such a routine reads out
//! of bounds. Slicing must stay inside the buffer for every input.

use libfuzzer_sys::fuzz_target;
use nostro2_nips::Nip44;
use nostro2_traits::{NostrKeypair, NostrSigner, SignerError};

struct Peer(k256::schnorr::SigningKey);

impl NostrSigner for Peer {
    fn sign_prehash(&self, id: &[u8; 32]) -> Result<[u8; 64], SignerError> {
        self.0
            .sign_raw(id, &[0_u8; 32])
            .map(|s| s.to_bytes())
            .map_err(|_| SignerError::InvalidSignature)
    }
    fn pubkey_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes().into()
    }
}

impl NostrKeypair for Peer {
    fn secret_bytes(&self) -> [u8; 32] {
        self.0.to_bytes().into()
    }
    fn generate() -> Self {
        Self::from_secret_bytes(&[1_u8; 32]).expect("fixed seed is valid")
    }
    fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Self, SignerError> {
        let field = k256::FieldBytes::from(*bytes);
        k256::schnorr::SigningKey::from_bytes(&field)
            .map(Self)
            .map_err(|_| SignerError::InvalidSignature)
    }
    fn ecdh_x(&self, _peer_xonly: &[u8; 32]) -> Result<[u8; 32], SignerError> {
        Ok([0_u8; 32])
    }
}

fuzz_target!(|data: &[u8]| {
    // Unpadding arbitrary bytes must never index past the end of the buffer.
    if let Ok(plaintext) = <Peer as Nip44>::unpad_v2(data) {
        // A successful unpad must describe a slice that really is inside the
        // input, and the padded length must be exactly what encryption would
        // have produced for it.
        assert!(plaintext.len() + 2 <= data.len());
        assert_eq!(
            data.len(),
            2 + <Peer as Nip44>::calc_padded_len(plaintext.len())
        );
    }

    // Padding is the inverse: whatever it produces must unpad back to the
    // original, for every length the format accepts.
    if !data.is_empty() && data.len() <= 65535 && std::str::from_utf8(data).is_ok() {
        let padded = <Peer as Nip44>::pad_v2(data).expect("a legal length must pad");
        let recovered = <Peer as Nip44>::unpad_v2(&padded).expect("padding must round-trip");
        assert_eq!(recovered.as_bytes(), data);
    }
});
