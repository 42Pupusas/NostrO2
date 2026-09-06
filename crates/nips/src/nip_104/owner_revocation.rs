//! NIP-104 — owner-to-device revocation.
//!
//! [`super::OwnerAttestation`] authorizes a device to act for an owner. This
//! is the statement that withdraws it: an event signed by the *owner* key
//! naming the device whose authorization is over.
//!
//! Dropping a session locally is not revocation. The revoked device still
//! holds its signed grant, and a grant is all that is needed to complete
//! another invite handshake — so a peer that merely forgets the session will
//! re-file the device the next time it hands out an invite. Revocation has to
//! be a statement other devices can verify and remember.
//!
//! ## Why the timestamps matter
//!
//! An owner may legitimately re-authorize a device it previously revoked (a
//! phone recovered rather than lost). So a revocation cannot simply blacklist
//! a device forever. It instead establishes a *cutoff*: every grant issued at
//! or before the revocation is dead, and only a grant issued strictly after it
//! can authorize the device again.
//!
//! Both statements are signed by the same owner key, so their `created_at`
//! values are as trustworthy as the grants themselves — an attacker holding a
//! stale grant cannot forge a newer one, and cannot backdate the revocation
//! without breaking its signature.

use nostro2_traits::NostrSigner;

use super::{Nip104Error, Result};

/// Event kind withdrawing an owner's authorization of one device.
///
/// A parameterized replaceable kind, like the attestation it revokes: the `d`
/// tag is the revoked device pubkey, so re-revoking the same device replaces
/// the previous statement instead of accumulating them.
pub const OWNER_REVOCATION_KIND: u32 = 30105;

/// Tag naming the device a revocation withdraws.
const DEVICE_TAG: &str = "d";

/// A signed statement that an owner key has withdrawn a device's authority.
///
/// Build one with [`OwnerRevocation::issue`] using the *owner's* signer,
/// publish it, and feed received ones to
/// [`super::SessionManager::apply_revocation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerRevocation {
    /// The owner identity that signed this revocation (x-only hex).
    owner: String,
    /// The device identity being revoked (x-only hex).
    device: String,
    /// When the revocation was issued; the cutoff grants are judged against.
    revoked_at: i64,
    /// The signed event carrying the revocation.
    event: nostro2::NostrNote,
}

impl OwnerRevocation {
    /// **Owner side.** Sign a statement withdrawing `device`'s authority to act
    /// for the owner key held by `owner_signer`.
    ///
    /// `revoked_at` is the event's `created_at` and becomes the cutoff: grants
    /// issued at or before it no longer authorize this device.
    ///
    /// # Errors
    /// [`Nip104Error::Signer`] if signing fails.
    pub fn issue<S: NostrSigner + ?Sized>(
        owner_signer: &S,
        device: &str,
        revoked_at: i64,
    ) -> Result<Self> {
        let mut tags = nostro2::NostrTags::new();
        tags.add_parameter_tag(device);
        let mut event = nostro2::NostrNote {
            kind: OWNER_REVOCATION_KIND,
            content: String::new(),
            created_at: revoked_at,
            tags,
            ..Default::default()
        };
        event
            .sign_with(owner_signer)
            .map_err(|_| Nip104Error::Signer(nostro2_traits::SignerError::InvalidSignature))?;
        Ok(Self {
            owner: owner_signer.public_key(),
            device: device.to_owned(),
            revoked_at,
            event,
        })
    }

    /// Wrap a revocation event received from the wire, verifying it fully.
    ///
    /// Checks the kind, the device `d` tag, and the signature. The author *is*
    /// the owner: a revocation signed by anyone else withdraws nothing, which
    /// is what stops one device from revoking its siblings.
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if the kind is wrong, the device tag is
    /// missing, or the signature does not verify.
    pub fn from_event(event: &nostro2::NostrNote) -> Result<Self> {
        use nostro2::NostrEvent as _;
        if event.kind != OWNER_REVOCATION_KIND {
            return Err(Nip104Error::InvalidInvite(
                "owner revocation has the wrong kind".into(),
            ));
        }
        if !event.verify() {
            return Err(Nip104Error::InvalidInvite(
                "owner revocation signature is invalid".into(),
            ));
        }
        let device = event
            .tags
            .find_tags_ref(DEVICE_TAG)
            .into_iter()
            .next()
            .ok_or_else(|| Nip104Error::InvalidInvite("owner revocation names no device".into()))?
            .to_owned();
        Ok(Self {
            owner: event.pubkey.clone(),
            device,
            revoked_at: event.created_at,
            event: event.clone(),
        })
    }

    /// The owner identity this revocation is signed by.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// The device identity this revocation withdraws.
    #[must_use]
    pub fn device(&self) -> &str {
        &self.device
    }

    /// The cutoff: grants issued at or before this instant are dead.
    #[must_use]
    pub const fn revoked_at(&self) -> i64 {
        self.revoked_at
    }

    /// The signed event, ready to publish.
    #[must_use]
    pub const fn event(&self) -> &nostro2::NostrNote {
        &self.event
    }

    /// Whether this revocation kills `grant`.
    ///
    /// True when both name the same owner and device *and* the grant was
    /// issued at or before the cutoff. A grant issued strictly later is the
    /// owner re-authorizing the device, and survives.
    ///
    /// The boundary is inclusive on purpose: a grant sharing the revocation's
    /// exact second cannot be shown to post-date it, and the safe reading of
    /// an ambiguous ordering is that the revocation wins.
    #[must_use]
    pub fn revokes(&self, grant: &super::OwnerAttestation) -> bool {
        self.owner == grant.owner()
            && self.device == grant.device()
            && grant.event().created_at <= self.revoked_at
    }

    /// Verify that `event` is a revocation issued by `owner` for `device`.
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if the event is malformed, unsigned, or
    /// does not name exactly this owner and device.
    pub fn verify(event: &nostro2::NostrNote, owner: &str, device: &str) -> Result<Self> {
        let revocation = Self::from_event(event)?;
        if revocation.owner != owner || revocation.device != device {
            return Err(Nip104Error::InvalidInvite(
                "owner revocation does not name this owner and device".into(),
            ));
        }
        Ok(revocation)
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
    fn an_issued_revocation_verifies_for_its_own_pair() {
        let owner = ident(0x21);
        let device = ident(0x22).public_key();

        let issued = OwnerRevocation::issue(&owner, &device, NOW).unwrap();
        assert_eq!(issued.owner(), owner.public_key());
        assert_eq!(issued.device(), device);
        assert_eq!(issued.revoked_at(), NOW);

        assert!(OwnerRevocation::verify(issued.event(), &owner.public_key(), &device).is_ok());
    }

    /// The property the whole transport rests on: a compromised device holds a
    /// valid grant and its own signing key, and must still be unable to cancel
    /// the owner's revocation of it.
    #[test]
    fn a_device_cannot_revoke_on_its_owners_behalf() {
        let owner = ident(0x23);
        let owner_pubkey = owner.public_key();
        let attacker = ident(0x24);
        let sibling = ident(0x25).public_key();

        let forged = OwnerRevocation::issue(&attacker, &sibling, NOW).unwrap();

        assert_eq!(forged.owner(), attacker.public_key());
        assert!(
            OwnerRevocation::verify(forged.event(), &owner_pubkey, &sibling).is_err(),
            "a device must not revoke a sibling on the owner's behalf"
        );

        let grant = super::super::OwnerAttestation::issue(&owner, &sibling, NOW).unwrap();
        assert!(
            !forged.revokes(&grant),
            "a foreign-signed revocation must not kill a real grant"
        );
    }

    /// A revocation kills the grants that preceded it, and only those: an owner
    /// that re-authorizes a recovered device must be able to.
    #[test]
    fn a_revocation_kills_earlier_grants_but_not_later_ones() {
        let owner = ident(0x26);
        let device = ident(0x27).public_key();

        let old_grant = super::super::OwnerAttestation::issue(&owner, &device, NOW - 60).unwrap();
        let same_second = super::super::OwnerAttestation::issue(&owner, &device, NOW).unwrap();
        let reissued = super::super::OwnerAttestation::issue(&owner, &device, NOW + 60).unwrap();

        let revocation = OwnerRevocation::issue(&owner, &device, NOW).unwrap();

        assert!(revocation.revokes(&old_grant));
        // Same-second grants cannot be shown to post-date the revocation, so
        // the revocation wins.
        assert!(revocation.revokes(&same_second));
        assert!(
            !revocation.revokes(&reissued),
            "an owner must be able to re-authorize a recovered device"
        );
    }

    /// A revocation is scoped to one device of one owner; it must not spill
    /// onto a sibling device or a different owner's grant.
    #[test]
    fn a_revocation_does_not_spill_across_devices_or_owners() {
        let owner = ident(0x28);
        let other_owner = ident(0x29);
        let device = ident(0x2a).public_key();
        let sibling = ident(0x2b).public_key();

        let revocation = OwnerRevocation::issue(&owner, &device, NOW).unwrap();

        let sibling_grant =
            super::super::OwnerAttestation::issue(&owner, &sibling, NOW - 60).unwrap();
        assert!(!revocation.revokes(&sibling_grant));

        let foreign_grant =
            super::super::OwnerAttestation::issue(&other_owner, &device, NOW - 60).unwrap();
        assert!(!revocation.revokes(&foreign_grant));
    }

    #[test]
    fn a_tampered_or_malformed_revocation_is_rejected() {
        let owner = ident(0x2c);
        let device = ident(0x2d).public_key();
        let issued = OwnerRevocation::issue(&owner, &device, NOW).unwrap();

        let mut wrong_author = issued.event().clone();
        wrong_author.pubkey = ident(0x2e).public_key();
        assert!(OwnerRevocation::from_event(&wrong_author).is_err());

        let mut retagged = issued.event().clone();
        retagged.tags = nostro2::NostrTags::new();
        retagged.tags.add_parameter_tag(&ident(0x2f).public_key());
        assert!(
            OwnerRevocation::from_event(&retagged).is_err(),
            "editing the device tag must break the signature"
        );

        let mut wrong_kind = issued.event().clone();
        wrong_kind.kind = super::super::OWNER_ATTESTATION_KIND;
        wrong_kind.sign_with(&owner).unwrap();
        assert!(
            OwnerRevocation::from_event(&wrong_kind).is_err(),
            "an attestation must not be readable as a revocation"
        );

        let mut no_device = nostro2::NostrNote {
            kind: OWNER_REVOCATION_KIND,
            created_at: NOW,
            ..Default::default()
        };
        no_device.sign_with(&owner).unwrap();
        assert!(OwnerRevocation::from_event(&no_device).is_err());
    }

    /// Backdating a revocation to before a grant would let a device that
    /// recovered a stale grant outlive its revocation.
    #[test]
    fn the_cutoff_cannot_be_moved_without_breaking_the_signature() {
        let owner = ident(0x30);
        let device = ident(0x31).public_key();
        let issued = OwnerRevocation::issue(&owner, &device, NOW).unwrap();

        let mut backdated = issued.event().clone();
        backdated.created_at = NOW - 86_400;
        assert!(
            OwnerRevocation::from_event(&backdated).is_err(),
            "moving the cutoff must break the signature"
        );
    }
}
