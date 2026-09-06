#![no_main]
//! NIP-44 decryption against arbitrary input.
//!
//! Decryption is the attack surface: the payload comes from a relay, so every
//! malformed, truncated, or hostile encoding reaches this code. It must
//! return an error rather than panic, and must never accept a payload it
//! cannot authenticate.

use libfuzzer_sys::fuzz_target;
use nostro2_nips::Nip44;
use nostro2_traits::{NostrKeypair, NostrSigner, SignerError};

/// Fixed keys: the fuzzer explores payloads, not key material, and a stable
/// pair keeps a crash reproducible from its input alone.
struct Peer(k256::schnorr::SigningKey);

impl Peer {
    fn new(seed: u8) -> Self {
        let bytes = k256::FieldBytes::from([seed; 32]);
        Self(k256::schnorr::SigningKey::from_bytes(&bytes).expect("fixed seed is a valid key"))
    }
}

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
        Self::new(1)
    }
    fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Self, SignerError> {
        let field = k256::FieldBytes::from(*bytes);
        k256::schnorr::SigningKey::from_bytes(&field)
            .map(Self)
            .map_err(|_| SignerError::InvalidSignature)
    }
    fn ecdh_x(&self, peer_xonly: &[u8; 32]) -> Result<[u8; 32], SignerError> {
        let mut compressed = [0_u8; 33];
        compressed[0] = 0x02;
        compressed[1..].copy_from_slice(peer_xonly);
        let public = k256::PublicKey::from_sec1_bytes(&compressed)
            .map_err(|_| SignerError::InvalidPublicKey)?;
        let secret = k256::SecretKey::from_slice(&self.0.to_bytes())
            .map_err(|_| SignerError::InvalidSignature)?;
        let shared = k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
        let mut point = [0_u8; 32];
        point.copy_from_slice(shared.raw_secret_bytes().as_slice());
        Ok(point)
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(payload) = std::str::from_utf8(data) else {
        return;
    };
    let receiver = Peer::new(1);
    let sender_pubkey = Peer::new(2).public_key();

    // Neither entry point may panic, whatever the payload.
    let v2 = receiver.nip_44_decrypt(payload, &sender_pubkey);
    let legacy = receiver.nip_44_decrypt_legacy(payload, &sender_pubkey);

    // The two formats are disjoint: a payload must never be accepted by both,
    // or a caller could be steered from the authenticated path to the weaker
    // one by the payload itself.
    assert!(
        !(v2.is_ok() && legacy.is_ok()),
        "a payload decrypted as both v2 and legacy"
    );
});
