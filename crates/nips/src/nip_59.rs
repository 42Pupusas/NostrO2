#[derive(Debug)]
pub enum Nip59Error {
    Nip44Error(crate::nip_44::Nip44Error),
    SerializationError(crate::json::JsonError),
    ParseError(String),
    SigningError,
}
impl std::fmt::Display for Nip59Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nip44Error(e) => write!(f, "Nip44 error: {e}"),
            Self::SerializationError(e) => write!(f, "serialization error: {e}"),
            Self::ParseError(e) => write!(f, "parse error: {e}"),
            Self::SigningError => f.write_str("signing error"),
        }
    }
}
impl std::error::Error for Nip59Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Nip44Error(e) => Some(e),
            Self::SerializationError(e) => Some(e),
            _ => None,
        }
    }
}
impl From<crate::nip_44::Nip44Error> for Nip59Error {
    fn from(err: crate::nip_44::Nip44Error) -> Self {
        Self::Nip44Error(err)
    }
}

/// The NIP-59 gift wrap kind.
pub const GIFTWRAP_KIND: u32 = 1059;

/// The NIP-59 seal kind.
pub const SEAL_KIND: u32 = 13;

/// The NIP-59 ephemeral gift wrap kind: same shape as [`GIFTWRAP_KIND`], but
/// relays must not store it.
///
/// Earlier releases of this crate emitted `20059` here, which no version of
/// NIP-59 defines.
pub const EPHEMERAL_GIFTWRAP_KIND: u32 = 21059;

/// Non-standard replaceable wrapper kind used by
/// [`Nip59::replaceable_giftwrap`].
pub const REPLACEABLE_GIFTWRAP_KIND: u32 = 10059;

/// Non-standard parameterized replaceable wrapper kind used by
/// [`Nip59::parameterized_giftwrap`].
pub const PARAMETERIZED_GIFTWRAP_KIND: u32 = 30059;

/// The wrapper kinds [`Nip59::rumor`] will unwrap: the two NIP-59 giftwraps
/// plus this crate's non-standard replaceable variants, which are still
/// giftwraps in structure.
const UNWRAPPABLE_KINDS: [u32; 4] = [
    GIFTWRAP_KIND,
    EPHEMERAL_GIFTWRAP_KIND,
    REPLACEABLE_GIFTWRAP_KIND,
    PARAMETERIZED_GIFTWRAP_KIND,
];

pub trait Nip59: crate::nip_44::Nip44 + nostro2::NostrSigner {
    /// Current Unix time minus a random jitter (0..=172800s, i.e. up to 2
    /// days), per NIP-59's recommendation to randomize seal/giftwrap
    /// timestamps so the real send time is obscured. Never returns a future
    /// or zero timestamp.
    #[must_use]
    fn jittered_timestamp() -> i64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0);
        let mut buf = [0_u8; 8];
        let _ = getrandom::fill(&mut buf);
        let jitter = i64::from_le_bytes(buf).rem_euclid(172_800);
        now - jitter
    }

    /// Unwraps a giftwrapped rumor, validating every layer.
    ///
    /// Beyond the two signatures, this enforces the structure NIP-59 requires,
    /// so a caller receives an object that actually is a rumor:
    ///
    /// * the wrapper is one of [`UNWRAPPABLE_KINDS`] and the inner layer is a
    ///   [`SEAL_KIND`] — otherwise a payload from an unrelated protocol
    ///   could be walked through this code path;
    /// * the seal carries no tags, as the spec requires;
    /// * the seal's author matches the rumor's, which is what stops a sender
    ///   impersonating a third party by editing the rumor's `pubkey`;
    /// * the rumor is **unsigned**, since a signed inner event destroys the
    ///   deniability the rumor exists to provide;
    /// * the rumor's `id` matches its own canonical hash, so the id a caller
    ///   stores or de-duplicates on is the one its content implies.
    ///
    /// # Errors
    ///
    /// - `ParseError` if any layer fails verification, parsing, or one of the
    ///   structural rules above.
    /// - `Nip44Error` if decryption of the giftwrap or seal fails.
    fn rumor(&self, giftwrap: &nostro2::NostrNote) -> Result<nostro2::NostrNote, Nip59Error> {
        use nostro2::NostrEvent;
        if !UNWRAPPABLE_KINDS.contains(&giftwrap.kind) {
            return Err(Nip59Error::ParseError(format!(
                "expected a giftwrap kind, got {}",
                giftwrap.kind
            )));
        }
        if !giftwrap.verify() {
            return Err(Nip59Error::ParseError(
                "Giftwrap signature verification failed".into(),
            ));
        }
        let seal_note = self
            .nip_44_decrypt(&giftwrap.content, &giftwrap.pubkey)?
            .parse::<nostro2::NostrNote>()
            .map_err(|_| {
                Nip59Error::ParseError("Failed to parse NostrNote from giftwrap".into())
            })?;
        if seal_note.kind != SEAL_KIND {
            return Err(Nip59Error::ParseError(format!(
                "expected a seal (kind {SEAL_KIND}), got {}",
                seal_note.kind
            )));
        }
        if !seal_note.tags.is_empty() {
            return Err(Nip59Error::ParseError(
                "a seal must carry no tags".into(),
            ));
        }
        if !seal_note.verify() {
            return Err(Nip59Error::ParseError(
                "Seal note signature verification failed".into(),
            ));
        }
        let rumor_note: nostro2::NostrNote = self
            .nip_44_decrypt(&seal_note.content.clone(), &seal_note.pubkey)?
            .parse()
            .map_err(|_| Nip59Error::ParseError("Failed to parse NostrNote from seal".into()))?;
        if seal_note.pubkey != rumor_note.pubkey {
            return Err(Nip59Error::ParseError(
                "Seal note pubkey does not match rumor note pubkey".into(),
            ));
        }
        if rumor_note.sig.is_some() {
            return Err(Nip59Error::ParseError(
                "a rumor must be unsigned".into(),
            ));
        }
        // `verify_content`, not `verify`: a rumor has no signature to check,
        // but its id must still be the hash of its own fields.
        if !rumor_note.verify_content() {
            return Err(Nip59Error::ParseError(
                "rumor id does not match its content".into(),
            ));
        }
        Ok(rumor_note)
    }
    /// Signs a rumor and encrypts it into a seal note for the peer.
    ///
    /// # Errors
    ///
    /// - `ParseError` if signing fails.
    /// - `SigningError` if the freshly-signed rumor fails verification.
    /// - `SerializationError` if the rumor cannot be serialized.
    /// - `Nip44Error` if NIP-44 encryption fails.
    fn seal(
        &self,
        rumor: &mut nostro2::NostrNote,
        peer_pubkey: &str,
    ) -> Result<nostro2::NostrNote, Nip59Error> {
        use nostro2::NostrEvent;
        if rumor.created_at == 0 {
            rumor.created_at = Self::jittered_timestamp();
        }
        // Sign to fix the author and compute the canonical id, then drop the
        // signature: a rumor is deniable precisely because it carries none.
        // The id stays, and must still hash the rumor's own fields.
        rumor
            .sign_with(self)
            .map_err(|_| Nip59Error::ParseError("Failed to sign NostrNote".into()))?;
        if !rumor.verify() {
            return Err(Nip59Error::SigningError);
        }
        rumor.sig.take();
        let mut seal = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(rumor)
                .map_err(Nip59Error::SerializationError)?,
            kind: SEAL_KIND,
            created_at: Self::jittered_timestamp(),
            ..Default::default()
        };
        self.nip44_encrypt_note(&mut seal, peer_pubkey)?;
        seal.sign_with(self)
            .map_err(|_| Nip59Error::ParseError("Failed to sign NostrNote".into()))?;
        if !seal.verify() {
            return Err(Nip59Error::SigningError);
        }
        Ok(seal)
    }
    /// Seals a rumor then wraps it in an ephemeral giftwrap (kind 1059).
    ///
    /// # Errors
    ///
    /// - `SerializationError` if the sealed note cannot be serialized.
    /// - `ParseError` if NIP-44 encryption or signing of the giftwrap fails.
    /// - `SigningError` propagated from [`seal`](Self::seal).
    fn giftwrap(
        &self,
        rumor: &mut nostro2::NostrNote,
        peer_pubkey: &str,
    ) -> Result<nostro2::NostrNote, Nip59Error>
    where
        Self: Sized,
    {
        let tk = Self::generate();
        let sealed = self.seal(rumor, peer_pubkey)?;
        let mut gw = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&sealed)
                .map_err(Nip59Error::SerializationError)?,
            kind: GIFTWRAP_KIND,
            pubkey: tk.public_key(),
            created_at: Self::jittered_timestamp(),
            ..Default::default()
        };
        gw.tags.add_pubkey_tag(peer_pubkey, None);
        tk.nip44_encrypt_note(&mut gw, peer_pubkey)
            .map_err(|_| Nip59Error::ParseError("Failed to sign NostrNote".into()))?;
        gw.sign_with(&tk)
            .map_err(|_| Nip59Error::ParseError("Failed to sign NostrNote".into()))?;
        Ok(gw)
    }
    /// **Non-standard.** Like [`giftwrap`](Self::giftwrap) but uses a
    /// replaceable event (kind 10059) signed by `self`.
    ///
    /// # Privacy
    ///
    /// NIP-59 giftwraps are signed by a one-time key precisely so the wrapper
    /// reveals nothing about the author. This variant signs with the caller's
    /// long-term identity and `p`-tags the recipient, so it publicly links the
    /// two. Kind 10059 is a library extension, not a NIP-59 kind. Use
    /// [`giftwrap`](Self::giftwrap) unless you specifically need a replaceable
    /// wrapper and accept that it is attributable.
    ///
    /// # Errors
    ///
    /// - `SerializationError` if the sealed note cannot be serialized.
    /// - `ParseError` if NIP-44 encryption or signing of the giftwrap fails.
    fn replaceable_giftwrap(
        &self,
        rumor: &mut nostro2::NostrNote,
        peer_pubkey: &str,
    ) -> Result<nostro2::NostrNote, Nip59Error> {
        let sealed = self.seal(rumor, peer_pubkey)?;
        let mut gw = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&sealed)
                .map_err(Nip59Error::SerializationError)?,
            kind: REPLACEABLE_GIFTWRAP_KIND,
            pubkey: self.public_key(),
            created_at: Self::jittered_timestamp(),
            ..Default::default()
        };
        gw.tags.add_pubkey_tag(peer_pubkey, None);
        self.nip44_encrypt_note(&mut gw, peer_pubkey)
            .map_err(|_| Nip59Error::ParseError("Failed to sign NostrNote".into()))?;
        gw.sign_with(self)
            .map_err(|_| Nip59Error::ParseError("Failed to sign NostrNote".into()))?;
        Ok(gw)
    }
    /// Like [`giftwrap`](Self::giftwrap) but uses the NIP-59 ephemeral
    /// giftwrap kind ([`EPHEMERAL_GIFTWRAP_KIND`]), which relays must not
    /// store. Signed by a fresh one-time key, like the standard giftwrap.
    ///
    /// # Errors
    ///
    /// - `SerializationError` if the sealed note cannot be serialized.
    /// - `ParseError` if NIP-44 encryption or signing of the giftwrap fails.
    fn ephemeral_giftwrap(
        &self,
        rumor: &mut nostro2::NostrNote,
        peer_pubkey: &str,
    ) -> Result<nostro2::NostrNote, Nip59Error>
    where
        Self: Sized,
    {
        let tk = Self::generate();
        let sealed = self.seal(rumor, peer_pubkey)?;
        let mut gw = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&sealed)
                .map_err(Nip59Error::SerializationError)?,
            kind: EPHEMERAL_GIFTWRAP_KIND,
            pubkey: tk.public_key(),
            created_at: Self::jittered_timestamp(),
            ..Default::default()
        };
        gw.tags.add_pubkey_tag(peer_pubkey, None);
        tk.nip44_encrypt_note(&mut gw, peer_pubkey)
            .map_err(|_| Nip59Error::ParseError("Failed to sign NostrNote".into()))?;
        gw.sign_with(&tk)
            .map_err(|_| Nip59Error::ParseError("Failed to sign NostrNote".into()))?;
        Ok(gw)
    }
    /// **Non-standard.** Like [`giftwrap`](Self::giftwrap) but uses a
    /// parameterized replaceable event (kind 30059) with the given `d_tag`.
    ///
    /// # Privacy
    ///
    /// As with [`replaceable_giftwrap`](Self::replaceable_giftwrap), this is
    /// signed by the caller's long-term identity and `p`-tags the recipient,
    /// so it links author and recipient in public. Kind 30059 is a library
    /// extension, not a NIP-59 kind.
    ///
    /// # Errors
    ///
    /// - `SerializationError` if the sealed note cannot be serialized.
    /// - `ParseError` if NIP-44 encryption or signing of the giftwrap fails.
    fn parameterized_giftwrap(
        &self,
        rumor: &mut nostro2::NostrNote,
        peer_pubkey: &str,
        d_tag: &str,
    ) -> Result<nostro2::NostrNote, Nip59Error> {
        let sealed = self.seal(rumor, peer_pubkey)?;
        let mut gw = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&sealed)
                .map_err(Nip59Error::SerializationError)?,
            kind: PARAMETERIZED_GIFTWRAP_KIND,
            pubkey: self.public_key(),
            created_at: Self::jittered_timestamp(),
            ..Default::default()
        };
        gw.tags.add_pubkey_tag(peer_pubkey, None);
        gw.tags.add_parameter_tag(d_tag);
        self.nip44_encrypt_note(&mut gw, peer_pubkey)
            .map_err(|_| Nip59Error::ParseError("Failed to sign NostrNote".into()))?;
        gw.sign_with(self)
            .map_err(|_| Nip59Error::ParseError("Failed to sign NostrNote".into()))?;
        Ok(gw)
    }
}

impl<T: crate::nip_44::Nip44 + nostro2::NostrSigner + ?Sized> Nip59 for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nip_44::Nip44 as _;
    use crate::tests::NipTester;
    use nostro2::{NostrEvent, NostrKeypair, NostrNote, NostrSigner};
    fn mknote(c: &str) -> NostrNote {
        NostrNote {
            content: c.into(),
            kind: 1,
            ..Default::default()
        }
    }
    #[test]
    fn test_seal_and_rumor_roundtrip() {
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let mut n = mknote("secret rumor");
        let g = sender.giftwrap(&mut n, &recv.public_key()).unwrap();
        assert_eq!(g.kind, 1059);
        assert!(g.verify());
        assert_eq!(recv.rumor(&g).unwrap().content, n.content);
    }
    /// The ephemeral wrapper must use the kind NIP-59 defines, or relays
    /// treat it as an unknown event rather than an ephemeral one.
    #[test]
    fn the_ephemeral_giftwrap_uses_the_spec_kind() {
        assert_eq!(EPHEMERAL_GIFTWRAP_KIND, 21059);
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let g = sender
            .ephemeral_giftwrap(&mut mknote("ephemeral"), &recv.public_key())
            .unwrap();
        assert_eq!(g.kind, EPHEMERAL_GIFTWRAP_KIND);
        assert!(g.verify());
        // It still unwraps: the ephemeral wrapper is a real giftwrap.
        assert_eq!(recv.rumor(&g).unwrap().content, "ephemeral");
    }

    /// A rumor is unsigned by definition. Accepting a signed one would hand
    /// the caller a verifiable statement while the layer's whole purpose is
    /// deniability.
    #[test]
    fn a_signed_rumor_is_rejected() {
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let recv_pk = recv.public_key();

        // Build a seal by hand around a *signed* inner event.
        let mut inner = mknote("signed inner");
        inner.sign_with(&sender).unwrap();
        assert!(inner.sig.is_some());

        let mut seal = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&inner).unwrap(),
            kind: SEAL_KIND,
            created_at: 1_700_000_000,
            ..Default::default()
        };
        sender.nip44_encrypt_note(&mut seal, &recv_pk).unwrap();
        seal.sign_with(&sender).unwrap();

        let tk = NipTester::generate();
        let mut gw = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&seal).unwrap(),
            kind: GIFTWRAP_KIND,
            created_at: 1_700_000_000,
            ..Default::default()
        };
        tk.nip44_encrypt_note(&mut gw, &recv_pk).unwrap();
        gw.sign_with(&tk).unwrap();

        let err = recv.rumor(&gw).unwrap_err();
        assert!(
            format!("{err}").contains("unsigned"),
            "expected the rumor to be refused for carrying a signature, got {err}"
        );
    }

    /// The rumor's id must hash its own fields. A mismatched id would be
    /// stored and de-duplicated on by the caller while naming nothing.
    #[test]
    fn a_rumor_with_a_forged_id_is_rejected() {
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let recv_pk = recv.public_key();

        let mut inner = mknote("honest");
        inner.pubkey = sender.public_key();
        inner.serialize_id().unwrap();
        inner.id = Some("ab".repeat(32));

        let mut seal = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&inner).unwrap(),
            kind: SEAL_KIND,
            created_at: 1_700_000_000,
            ..Default::default()
        };
        sender.nip44_encrypt_note(&mut seal, &recv_pk).unwrap();
        seal.sign_with(&sender).unwrap();

        let tk = NipTester::generate();
        let mut gw = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&seal).unwrap(),
            kind: GIFTWRAP_KIND,
            created_at: 1_700_000_000,
            ..Default::default()
        };
        tk.nip44_encrypt_note(&mut gw, &recv_pk).unwrap();
        gw.sign_with(&tk).unwrap();

        assert!(recv.rumor(&gw).is_err());
    }

    /// A payload from another protocol must not be walked through the NIP-59
    /// path just because its layers happen to decrypt.
    #[test]
    fn a_wrong_outer_or_seal_kind_is_rejected() {
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let recv_pk = recv.public_key();

        // A well-formed giftwrap, then re-kinded to something else.
        let mut wrong_outer = sender
            .giftwrap(&mut mknote("payload"), &recv_pk)
            .unwrap();
        wrong_outer.kind = 1;
        assert!(recv.rumor(&wrong_outer).is_err());

        // An inner layer that is not a seal.
        let mut inner = mknote("payload");
        inner.pubkey = sender.public_key();
        inner.serialize_id().unwrap();
        let mut not_a_seal = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&inner).unwrap(),
            kind: 1,
            created_at: 1_700_000_000,
            ..Default::default()
        };
        sender.nip44_encrypt_note(&mut not_a_seal, &recv_pk).unwrap();
        not_a_seal.sign_with(&sender).unwrap();

        let tk = NipTester::generate();
        let mut gw = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&not_a_seal).unwrap(),
            kind: GIFTWRAP_KIND,
            created_at: 1_700_000_000,
            ..Default::default()
        };
        tk.nip44_encrypt_note(&mut gw, &recv_pk).unwrap();
        gw.sign_with(&tk).unwrap();
        assert!(recv.rumor(&gw).is_err());
    }

    /// The author check is what stops a sender attributing a message to a
    /// third party. It was already present; this pins it.
    #[test]
    fn a_rumor_attributed_to_a_third_party_is_rejected() {
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let victim = NipTester::generate();
        let recv_pk = recv.public_key();

        let mut inner = mknote("not mine");
        inner.pubkey = victim.public_key();
        inner.serialize_id().unwrap();

        let mut seal = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&inner).unwrap(),
            kind: SEAL_KIND,
            created_at: 1_700_000_000,
            ..Default::default()
        };
        sender.nip44_encrypt_note(&mut seal, &recv_pk).unwrap();
        seal.sign_with(&sender).unwrap();

        let tk = NipTester::generate();
        let mut gw = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&seal).unwrap(),
            kind: GIFTWRAP_KIND,
            created_at: 1_700_000_000,
            ..Default::default()
        };
        tk.nip44_encrypt_note(&mut gw, &recv_pk).unwrap();
        gw.sign_with(&tk).unwrap();

        assert!(recv.rumor(&gw).is_err());
    }

    /// A seal carries no tags. Tags there would be public metadata on a layer
    /// that exists to carry none.
    #[test]
    fn a_seal_with_tags_is_rejected() {
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let recv_pk = recv.public_key();

        let mut inner = mknote("payload");
        inner.pubkey = sender.public_key();
        inner.serialize_id().unwrap();

        let mut seal = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&inner).unwrap(),
            kind: SEAL_KIND,
            created_at: 1_700_000_000,
            ..Default::default()
        };
        seal.tags.add_pubkey_tag(&recv_pk, None);
        sender.nip44_encrypt_note(&mut seal, &recv_pk).unwrap();
        seal.sign_with(&sender).unwrap();

        let tk = NipTester::generate();
        let mut gw = nostro2::NostrNote {
            content: crate::json::NipJson::to_string(&seal).unwrap(),
            kind: GIFTWRAP_KIND,
            created_at: 1_700_000_000,
            ..Default::default()
        };
        tk.nip44_encrypt_note(&mut gw, &recv_pk).unwrap();
        gw.sign_with(&tk).unwrap();

        assert!(recv.rumor(&gw).is_err());
    }

    #[test]
    fn test_parameterized_rumor() {
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let mut n = mknote("secret rumor");
        let g = sender
            .parameterized_giftwrap(&mut n, &recv.public_key(), "test-d")
            .unwrap();
        assert_eq!(g.kind, 30059);
        assert!(g.verify());
        assert_eq!(recv.rumor(&g).unwrap().content, n.content);
    }
    #[test]
    fn test_replaceable_giftwrap_kind() {
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let mut s = sender
            .seal(&mut mknote("replaceable"), &recv.public_key())
            .unwrap();
        assert_eq!(
            sender
                .replaceable_giftwrap(&mut s, &recv.public_key())
                .unwrap()
                .kind,
            10059
        );
    }
    #[test]
    fn test_ephemeral_giftwrap_kind() {
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let mut s = sender
            .seal(&mut mknote("ephemeral"), &recv.public_key())
            .unwrap();
        assert_eq!(
            sender
                .ephemeral_giftwrap(&mut s, &recv.public_key())
                .unwrap()
                .kind,
            EPHEMERAL_GIFTWRAP_KIND
        );
    }
    #[test]
    fn test_parameterized_giftwrap_tag_and_kind() {
        let sender = NipTester::generate();
        let recv = NipTester::generate();
        let mut s = sender
            .seal(&mut mknote("param"), &recv.public_key())
            .unwrap();
        let g = sender
            .parameterized_giftwrap(&mut s, &recv.public_key(), "test-d")
            .unwrap();
        assert_eq!(g.kind, 30059);
        assert_eq!(g.tags.first_parameter(), Some("test-d".into()));
    }
    fn dummy_json_err() -> crate::json::JsonError {
        crate::json::NipJson::parse_str::<i32>("!!!").unwrap_err()
    }
    #[test]
    fn error_display_covers_all_variants() {
        for err in &[
            Nip59Error::Nip44Error(crate::Nip44Error::SharedSecretError),
            Nip59Error::SerializationError(dummy_json_err()),
            Nip59Error::ParseError("bad input".into()),
            Nip59Error::SigningError,
        ] {
            assert!(!format!("{err}").is_empty());
        }
    }
    #[test]
    fn error_source_delegates() {
        use std::error::Error;
        assert!(Nip59Error::SigningError.source().is_none());
        assert!(Nip59Error::ParseError("x".into()).source().is_none());
        assert!(
            Nip59Error::Nip44Error(crate::Nip44Error::SharedSecretError)
                .source()
                .is_some()
        );
        assert!(
            Nip59Error::SerializationError(dummy_json_err())
                .source()
                .is_some()
        );
    }
}
