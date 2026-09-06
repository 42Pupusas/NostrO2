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

/// Tag carrying the unix timestamp after which a grant is no longer valid,
/// following NIP-40's `expiration` convention.
const EXPIRATION_TAG: &str = "expiration";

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
    /// Unix timestamp after which this grant is no longer valid, if it carries
    /// one. `None` is a grant that never expires.
    expires_at: Option<i64>,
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
        Self::issue_until(owner_signer, device, created_at, None)
    }

    /// **Owner side.** Sign a grant that stops being valid after
    /// `expires_at`.
    ///
    /// A grant with no expiry authorizes the device until the owner's key
    /// itself is retired, which for a lost or stolen device is indefinitely.
    /// Prefer a bounded lifetime and re-issue; the `d` tag makes re-issuing
    /// replace the old grant rather than accumulate grants.
    ///
    /// The expiry is inside the signed event, so it cannot be stripped or
    /// extended without invalidating the signature.
    ///
    /// # Errors
    /// [`Nip104Error::Signer`] if signing fails.
    pub fn issue_until<S: NostrSigner + ?Sized>(
        owner_signer: &S,
        device: &str,
        created_at: i64,
        expires_at: Option<i64>,
    ) -> Result<Self> {
        let mut tags = nostro2::NostrTags::new();
        tags.add_parameter_tag(device);
        if let Some(expiry) = expires_at {
            tags.add_custom_tag(EXPIRATION_TAG, &expiry.to_string());
        }
        let mut event = nostro2::NostrNote {
            kind: OWNER_ATTESTATION_KIND,
            content: String::new(),
            created_at,
            tags,
            ..Default::default()
        };
        event
            .sign_with(owner_signer)
            .map_err(|_| Nip104Error::Signer(nostro2_traits::SignerError::InvalidSignature))?;
        Ok(Self {
            owner: owner_signer.public_key(),
            device: device.to_owned(),
            expires_at,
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
            .ok_or_else(|| Nip104Error::InvalidInvite("owner attestation names no device".into()))?
            .to_owned();
        // An unparseable expiry is refused rather than read as "never
        // expires": the lenient reading turns a typo into a permanent grant.
        let expires_at = match event.tags.find_tags_ref(EXPIRATION_TAG).into_iter().next() {
            Some(raw) => Some(raw.parse::<i64>().map_err(|_| {
                Nip104Error::InvalidInvite(format!(
                    "owner attestation has an unparseable expiration: {raw}"
                ))
            })?),
            None => None,
        };
        Ok(Self {
            owner: event.pubkey.clone(),
            device,
            expires_at,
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

    /// When this grant stops being valid, if it says.
    ///
    /// `None` means it never expires, which is a policy choice the issuer made
    /// and a consumer may wish to refuse.
    #[must_use]
    pub const fn expires_at(&self) -> Option<i64> {
        self.expires_at
    }

    /// Whether this grant has expired as of `now` (unix seconds).
    ///
    /// A grant with no expiry is never expired.
    #[must_use]
    pub fn is_expired_at(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|expiry| now >= expiry)
    }

    /// Whether this grant authorizes `device` to act for `owner`.
    ///
    /// Both ends are checked: a grant for a different device, or one signed by
    /// a different owner, authorizes nothing here. This ignores expiry — use
    /// [`Self::authorizes_at`] where a clock is available.
    #[must_use]
    pub fn authorizes(&self, owner: &str, device: &str) -> bool {
        self.owner == owner && self.device == device
    }

    /// Whether this grant authorizes `device` to act for `owner` at `now`.
    ///
    /// Identical to [`Self::authorizes`] but also refuses an expired grant.
    #[must_use]
    pub fn authorizes_at(&self, owner: &str, device: &str, now: i64) -> bool {
        self.authorizes(owner, device) && !self.is_expired_at(now)
    }

    /// Verify that `event` is an owner grant binding `device` to `owner`, with
    /// **expiry left unchecked**.
    ///
    /// The suffix is the warning: a grant that carries an expiration still
    /// passes here after it lapses, so a caller holding this result must
    /// enforce [`Self::expires_at`] itself. Prefer [`Self::verify_at`] wherever
    /// a clock is available — including this manager's own handshakes, which
    /// use it.
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if the event is malformed, unsigned, or
    /// does not bind exactly this owner and device.
    pub fn verify_without_expiry(
        event: &nostro2::NostrNote,
        owner: &str,
        device: &str,
    ) -> Result<Self> {
        let attestation = Self::from_event(event)?;
        if !attestation.authorizes(owner, device) {
            return Err(Nip104Error::InvalidInvite(
                "owner attestation does not bind this owner and device".into(),
            ));
        }
        Ok(attestation)
    }

    /// Verify that `event` is an owner grant binding `device` to `owner` and
    /// still valid at `now` (unix seconds).
    ///
    /// The expiry-aware form of [`Self::verify_without_expiry`], and the one
    /// to prefer wherever a clock is available.
    ///
    /// # Errors
    /// As [`Self::verify`], plus [`Nip104Error::InvalidInvite`] if the grant
    /// has expired.
    pub fn verify_at(
        event: &nostro2::NostrNote,
        owner: &str,
        device: &str,
        now: i64,
    ) -> Result<Self> {
        let attestation = Self::verify_without_expiry(event, owner, device)?;
        if attestation.is_expired_at(now) {
            return Err(Nip104Error::InvalidInvite(
                "owner attestation has expired".into(),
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
            OwnerAttestation::verify_without_expiry(issued.event(), &owner.public_key(), &device)
                .unwrap();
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
            OwnerAttestation::verify_without_expiry(
                issued.event(),
                &owner.public_key(),
                &other_device
            )
            .is_err()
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
            OwnerAttestation::verify_without_expiry(
                forged.event(),
                &victim_owner,
                &attacker_pubkey
            )
            .is_err(),
            "a self-signed grant must not authorize a foreign owner"
        );
    }

    /// A grant with no expiry authorizes its device forever, which for a lost
    /// device means indefinitely. A bounded grant must actually stop.
    #[test]
    fn an_expired_grant_no_longer_authorizes() {
        let owner = ident(0x10);
        let device = ident(0x11).public_key();
        let owner_pubkey = owner.public_key();
        let expiry = NOW + 3600;

        let grant = OwnerAttestation::issue_until(&owner, &device, NOW, Some(expiry)).unwrap();
        assert_eq!(grant.expires_at(), Some(expiry));

        assert!(!grant.is_expired_at(expiry - 1));
        assert!(grant.authorizes_at(&owner_pubkey, &device, expiry - 1));
        assert!(
            OwnerAttestation::verify_at(grant.event(), &owner_pubkey, &device, expiry - 1).is_ok()
        );

        // The expiry is inclusive: at the stated second the grant is spent.
        assert!(grant.is_expired_at(expiry));
        assert!(!grant.authorizes_at(&owner_pubkey, &device, expiry));
        assert!(grant.is_expired_at(expiry + 1));

        let err = OwnerAttestation::verify_at(grant.event(), &owner_pubkey, &device, expiry + 1)
            .unwrap_err();
        assert!(
            matches!(err, Nip104Error::InvalidInvite(_)),
            "an expired grant still authorized, got {err:?}"
        );

        // The clockless call cannot check expiry and says so in its docs; it
        // still accepts the lapsed grant.
        assert!(
            OwnerAttestation::verify_without_expiry(grant.event(), &owner_pubkey, &device).is_ok()
        );
    }

    /// A grant with no expiration never lapses, and that is a deliberate
    /// property a consumer can detect and refuse.
    #[test]
    fn a_grant_without_an_expiry_never_lapses() {
        let owner = ident(0x12);
        let device = ident(0x13).public_key();
        let grant = OwnerAttestation::issue(&owner, &device, NOW).unwrap();

        assert_eq!(grant.expires_at(), None);
        assert!(!grant.is_expired_at(NOW));
        assert!(!grant.is_expired_at(i64::MAX));
        assert!(grant.authorizes_at(&owner.public_key(), &device, i64::MAX));
    }

    /// The expiry rides inside the signed event, so extending or stripping it
    /// breaks the signature rather than buying more time.
    #[test]
    fn the_expiry_cannot_be_extended_without_breaking_the_signature() {
        let owner = ident(0x14);
        let device = ident(0x15).public_key();
        let expiry = NOW + 60;
        let grant = OwnerAttestation::issue_until(&owner, &device, NOW, Some(expiry)).unwrap();

        let mut extended = grant.event().clone();
        extended.tags = nostro2::NostrTags::new();
        extended.tags.add_parameter_tag(&device);
        extended
            .tags
            .add_custom_tag("expiration", &(expiry + 86_400).to_string());
        assert!(
            OwnerAttestation::from_event(&extended).is_err(),
            "editing the expiry must break the signature"
        );

        let mut stripped = grant.event().clone();
        stripped.tags = nostro2::NostrTags::new();
        stripped.tags.add_parameter_tag(&device);
        assert!(
            OwnerAttestation::from_event(&stripped).is_err(),
            "removing the expiry must break the signature"
        );
    }

    /// An expiry that is not a number is refused. Reading it as "no expiry"
    /// would turn a malformed tag into a permanent grant.
    #[test]
    fn an_unparseable_expiry_is_refused_rather_than_ignored() {
        let owner = ident(0x16);
        let device = ident(0x17).public_key();

        let mut event = nostro2::NostrNote {
            kind: OWNER_ATTESTATION_KIND,
            created_at: NOW,
            ..Default::default()
        };
        event.tags.add_parameter_tag(&device);
        event.tags.add_custom_tag("expiration", "whenever");
        event.sign_with(&owner).unwrap();

        let err = OwnerAttestation::from_event(&event).unwrap_err();
        assert!(matches!(err, Nip104Error::InvalidInvite(_)), "got {err:?}");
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
