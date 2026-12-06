use nostro2::NostrEvent;
use nostro2_traits::hex::FromHex as _;
use slh_dsa::{Signature, VerifyingKey};

use crate::{Params, QuantumError, QuantumKeypair};

/// SLH-DSA verification for any Nostr event, owned or borrowed.
pub trait QuantumVerify: NostrEvent {
    /// Check that the id matches the content and that the signature is valid
    /// for the id under the event's pubkey.
    ///
    /// # Errors
    /// Returns the first check that failed.
    fn verify_quantum(&self) -> Result<(), QuantumError> {
        let id = self.id_bytes().ok_or(QuantumError::MissingId)?;
        if id != self.compute_id_bytes() {
            return Err(QuantumError::IdMismatch);
        }
        let pubkey = self.pubkey_bytes().ok_or(QuantumError::InvalidPublicKey)?;
        let key = VerifyingKey::<Params>::try_from(pubkey.as_slice())
            .map_err(|_| QuantumError::InvalidPublicKey)?;
        let sig_bytes = self
            .sig_hex()
            .ok_or(QuantumError::MissingSignature)?
            .decode_hex()
            .map_err(|_| QuantumError::InvalidSignature)?;
        let sig = Signature::<Params>::try_from(sig_bytes.as_slice())
            .map_err(|_| QuantumError::InvalidSignature)?;
        key.try_verify_with_context(&id, QuantumKeypair::CONTEXT, &sig)
            .map_err(|_| QuantumError::InvalidSignature)
    }
}

impl<T: NostrEvent> QuantumVerify for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use nostro2::{NostrNote, NostrNoteBuilder};

    fn signed_note(kp: &QuantumKeypair) -> NostrNote {
        let mut note = NostrNoteBuilder::text_note("hello from the future").build();
        note.tags.add_custom_tag("t", "pq");
        kp.sign_note(&mut note).unwrap();
        note
    }

    #[test]
    fn signed_note_verifies_and_rejects_tampering() {
        let kp = QuantumKeypair::generate();
        let note = signed_note(&kp);
        note.verify_quantum().unwrap();

        let mut content = note.clone();
        content.content.push('!');
        assert!(matches!(
            content.verify_quantum(),
            Err(QuantumError::IdMismatch)
        ));

        let mut sig = note.clone();
        let mut bytes = sig.sig.unwrap().decode_hex().unwrap();
        bytes[100] ^= 1;
        sig.sig = Some(nostro2_traits::hex::Hexable::to_hex(bytes.as_slice()));
        assert!(matches!(
            sig.verify_quantum(),
            Err(QuantumError::InvalidSignature)
        ));

        let mut truncated = note.clone();
        truncated.sig = Some("ab".repeat(64));
        assert!(matches!(
            truncated.verify_quantum(),
            Err(QuantumError::InvalidSignature)
        ));

        let mut other_key = note;
        other_key.pubkey = QuantumKeypair::generate().public_key();
        other_key.serialize_id().unwrap();
        assert!(matches!(
            other_key.verify_quantum(),
            Err(QuantumError::InvalidSignature)
        ));
    }

    #[test]
    fn unsigned_note_is_rejected() {
        let mut note = NostrNoteBuilder::text_note("unsigned").build();
        assert!(matches!(
            note.verify_quantum(),
            Err(QuantumError::MissingId)
        ));
        note.pubkey = QuantumKeypair::generate().public_key();
        note.serialize_id().unwrap();
        assert!(matches!(
            note.verify_quantum(),
            Err(QuantumError::MissingSignature)
        ));
    }

    #[test]
    fn signed_note_survives_json_round_trip() {
        let note = signed_note(&QuantumKeypair::generate());
        let parsed: NostrNote = note.serialize().unwrap().parse().unwrap();
        parsed.verify_quantum().unwrap();
    }
}
