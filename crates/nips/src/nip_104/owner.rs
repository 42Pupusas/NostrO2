//! NIP-104 — owner-to-device authorization.
//!
//! A multi-device peer groups several device sessions under one *owner*
//! identity, so that one `send` fans out to every device that owner runs.
//! That grouping is a security boundary: whatever key names the peer is the
//! key an application shows the user, and every device filed under it
//! receives the peer's mail.
//!
//! The invite handshake authenticates the *device* (the inner DH layer proves
//! possession of the device secret) but the owner key rides along as a plain
//! field in the payload. A device can therefore claim any owner it likes. An
//! [`OwnerAttestation`] is the missing proof: a statement signed by the owner
//! key itself that names the device it authorizes.
//!
//! Verification is deliberately total — kind, both pubkey fields, and the
//! Schnorr signature over the canonical id are all checked here, so a caller
//! cannot accidentally accept a half-checked attestation.

use nostro2_traits::NostrSigner;

use super::{Nip104Error, Result};

/// Event kind carrying an owner's authorization of one device.
///
/// A parameterized replaceable kind: the `d` tag is the authorized device
/// pubkey, so re-issuing for the same device replaces the old grant rather
/// than accumulating grants.
pub const OWNER_ATTESTATION_KIND: u32 = 30104;

/// Tag naming the device an attestation authorizes.
const DEVICE_TAG: &str = "d";

/// A signed statement that an owner key vouches for a device key.
///
/// Build one with [`OwnerAttestation::issue`] using the *owner's* signer, ship
/// it alongside the invite response, and verify it with
/// [`OwnerAttestation::verify`] before filing the device under that owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerAttestation {
    /// The owner identity that signed this grant (x-only hex).
    owner: String,
    /// The device identity being authorized (x-only hex).
    device: String,
    /// The signed event carrying the grant.
    event: nostro2::NostrNote,
}

impl OwnerAttestation {
    /// **Owner side.** Sign a grant authorizing `device` to act for the owner
    /// key held by `owner_signer`.
    ///
    /// # Errors
    /// [`Nip104Error::Signer`] if signing fails.
    pub fn issue<S: NostrSigner + ?Sized>(
        owner_signer: &S,
        device: &str,
        created_at: i64,
    ) -> Result<Self> {
        let mut tags = nostro2::NostrTags::new();
        tags.add_parameter_tag(device);
        let mut event = nostro2::NostrNote {
            kind: OWNER_ATTESTATION_KIND,
            content: String::new(),
            created_at,
            tags,
            ..Default::default()
        };
        event.sign_with(owner_signer).map_err(|_| {
            Nip104Error::Signer(nostro2_traits::SignerError::InvalidSignature)
        })?;
        Ok(Self {
            owner: owner_signer.public_key(),
            device: device.to_owned(),
            event,
        })
    }

    /// Wrap an attestation event received from the wire, verifying it fully.
    ///
    /// Checks the kind, that the event carries a device `d` tag, and that the
    /// signature is valid for the event's own author. The author *is* the
    /// owner: an attestation signed by anyone else authorizes nothing.
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if the kind is wrong, the device tag is
    /// missing, or the signature does not verify.
    pub fn from_event(event: &nostro2::NostrNote) -> Result<Self> {
        use nostro2::NostrEvent as _;
        if event.kind != OWNER_ATTESTATION_KIND {
            return Err(Nip104Error::InvalidInvite(
                "owner attestation has the wrong kind".into(),
            ));
        }
        if !event.verify() {
            return Err(Nip104Error::InvalidInvite(
                "owner attestation signature is invalid".into(),
            ));
        }
        let device = event
            .tags
            .find_tags_ref(DEVICE_TAG)
            .into_iter()
            .next()
            .ok_or_else(|| {
                Nip104Error::InvalidInvite("owner attestation names no device".into())
            })?
            .to_owned();
        Ok(Self {
            owner: event.pubkey.clone(),
            device,
            event: event.clone(),
        })
    }

    /// The owner identity this grant is signed by.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// The device identity this grant authorizes.
    #[must_use]
    pub fn device(&self) -> &str {
        &self.device
    }

    /// The signed event, ready to publish or attach to a handshake.
    #[must_use]
    pub const fn event(&self) -> &nostro2::NostrNote {
        &self.event
    }

    /// Whether this grant authorizes `device` to act for `owner`.
    ///
    /// Both ends are checked: a grant for a different device, or one signed by
    /// a different owner, authorizes nothing here.
    #[must_use]
    pub fn authorizes(&self, owner: &str, device: &str) -> bool {
        self.owner == owner && self.device == device
    }

    /// Verify that `event` is an owner grant binding `device` to `owner`.
    ///
    /// This is the single call a router needs: it re-verifies the signature
    /// and both identities together, so there is no way to check one and
    /// forget the other.
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if the event is malformed, unsigned, or
    /// does not bind exactly this owner and device.
    pub fn verify(event: &nostro2::NostrNote, owner: &str, device: &str) -> Result<Self> {
        let attestation = Self::from_event(event)?;
        if !attestation.authorizes(owner, device) {
            return Err(Nip104Error::InvalidInvite(
                "owner attestation does not bind this owner and device".into(),
            ));
        }
        Ok(attestation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostro2_traits::NostrKeypair as _;

    type K = crate::tests::NipTester;

    fn ident(seed: u8) -> K {
        K::from_secret_bytes(&[seed; 32]).unwrap()
    }

    const NOW: i64 = 1_700_000_000;

    #[test]
    fn an_issued_grant_verifies_for_its_own_pair() {
        let owner = ident(0x01);
        let device = ident(0x02).public_key();

        let issued = OwnerAttestation::issue(&owner, &device, NOW).unwrap();
        assert_eq!(issued.owner(), owner.public_key());
        assert_eq!(issued.device(), device);

        let verified =
            OwnerAttestation::verify(issued.event(), &owner.public_key(), &device).unwrap();
        assert!(verified.authorizes(&owner.public_key(), &device));
    }

    #[test]
    fn a_grant_for_one_device_does_not_authorize_another() {
        let owner = ident(0x03);
        let device = ident(0x04).public_key();
        let other_device = ident(0x05).public_key();

        let issued = OwnerAttestation::issue(&owner, &device, NOW).unwrap();
        assert!(!issued.authorizes(&owner.public_key(), &other_device));
        assert!(
            OwnerAttestation::verify(issued.event(), &owner.public_key(), &other_device).is_err()
        );
    }

    /// The core property: a device cannot mint its own authorization. Signing
    /// a grant that *names* a victim owner does not make the event's author
    /// that owner, and verification keys off the author.
    #[test]
    fn a_device_cannot_forge_a_grant_for_an_owner_it_does_not_hold() {
        let victim_owner = ident(0x06).public_key();
        let attacker = ident(0x07);
        let attacker_pubkey = attacker.public_key();

        // The attacker signs a grant for itself with its own key.
        let forged = OwnerAttestation::issue(&attacker, &attacker_pubkey, NOW).unwrap();

        // It authorizes the attacker for the attacker, and nothing more.
        assert!(forged.authorizes(&attacker_pubkey, &attacker_pubkey));
        assert!(!forged.authorizes(&victim_owner, &attacker_pubkey));
        assert!(
            OwnerAttestation::verify(forged.event(), &victim_owner, &attacker_pubkey).is_err(),
            "a self-signed grant must not authorize a foreign owner"
        );
    }

    #[test]
    fn a_tampered_grant_is_rejected() {
        let owner = ident(0x08);
        let device = ident(0x09).public_key();
        let issued = OwnerAttestation::issue(&owner, &device, NOW).unwrap();

        let mut tampered = issued.event().clone();
        tampered.pubkey = ident(0x0a).public_key();
        assert!(OwnerAttestation::from_event(&tampered).is_err());

        let mut retagged = issued.event().clone();
        retagged.tags = nostro2::NostrTags::new();
        retagged.tags.add_parameter_tag(&ident(0x0b).public_key());
        assert!(
            OwnerAttestation::from_event(&retagged).is_err(),
            "editing the device tag must break the signature"
        );
    }

    #[test]
    fn a_wrong_kind_or_missing_device_tag_is_rejected() {
        let owner = ident(0x0c);
        let device = ident(0x0d).public_key();

        let mut wrong_kind = OwnerAttestation::issue(&owner, &device, NOW)
            .unwrap()
            .event()
            .clone();
        wrong_kind.kind = 1;
        wrong_kind.sign_with(&owner).unwrap();
        assert!(OwnerAttestation::from_event(&wrong_kind).is_err());

        let mut no_tag = nostro2::NostrNote {
            kind: OWNER_ATTESTATION_KIND,
            created_at: NOW,
            ..Default::default()
        };
        no_tag.sign_with(&owner).unwrap();
        assert!(OwnerAttestation::from_event(&no_tag).is_err());
    }
}
