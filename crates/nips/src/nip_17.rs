#[derive(Debug)]
pub enum Nip17Error {
    SigningError(nostro2::errors::NostrErrors),
    Nip44Error(crate::nip_44::Nip44Error),
    ParseError(String),
    Nip59Error(crate::nip_59::Nip59Error),
}
impl std::fmt::Display for Nip17Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nip44Error(e) => write!(f, "Nip44Error: {e}"),
            Self::ParseError(e) => write!(f, "ParseError: {e}"),
            Self::SigningError(e) => write!(f, "SigningError: {e}"),
            Self::Nip59Error(e) => write!(f, "Nip59Error: {e}"),
        }
    }
}
impl std::error::Error for Nip17Error {}
impl From<crate::nip_44::Nip44Error> for Nip17Error {
    fn from(err: crate::nip_44::Nip44Error) -> Self {
        Self::Nip44Error(err)
    }
}
impl From<crate::nip_59::Nip59Error> for Nip17Error {
    fn from(err: crate::nip_59::Nip59Error) -> Self {
        Self::Nip59Error(err)
    }
}

pub trait Nip17: crate::nip_59::Nip59 {
    /// Wraps a direct message (kind 14) in a NIP-59 giftwrap for the recipient.
    ///
    /// The rumor `p`-tags the recipient and carries the real send time: a
    /// NIP-17 conversation is identified by the rumor's author together with
    /// its `p` tags, and `created_at` on the rumor is the canonical message
    /// time. Only the seal and giftwrap timestamps are randomized, which is
    /// what hides the send time from a relay.
    ///
    /// This returns the recipient's copy. A client that wants the message in
    /// its own history sends a second giftwrap addressed to itself.
    ///
    /// # Errors
    ///
    /// - `Nip59Error` if giftwrapping fails.
    fn private_dm(&self, dm: &str, recipient: &str) -> Result<nostro2::NostrNote, Nip17Error>
    where
        Self: Sized,
    {
        let mut dm_note = nostro2::NostrNote {
            content: dm.to_string(),
            kind: 14,
            created_at: Self::now(),
            ..Default::default()
        };
        dm_note.tags.add_pubkey_tag(recipient, None);
        Ok(self.giftwrap(&mut dm_note, recipient)?)
    }

    /// Current Unix time in seconds.
    #[must_use]
    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0)
    }

    /// Creates a signed kind-10050 note listing preferred DM relays.
    ///
    /// Each relay gets its own `["relay", url]` row, as NIP-17 specifies.
    ///
    /// # Errors
    ///
    /// - `SigningError` if the note cannot be signed.
    fn preferred_relays(&self, relays: &[&str]) -> Result<nostro2::NostrNote, Nip17Error> {
        let mut note = nostro2::NostrNote {
            kind: 10050,
            created_at: Self::now(),
            ..Default::default()
        };
        for relay in relays {
            note.tags
                .add_row(["relay".to_string(), (*relay).to_string()]);
        }
        note.sign_with(self).map_err(Nip17Error::SigningError)?;
        Ok(note)
    }

    /// Former name of [`preferred_relays`](Self::preferred_relays).
    ///
    /// # Errors
    ///
    /// - `SigningError` if the note cannot be signed.
    #[deprecated(since = "0.6.0", note = "renamed to `preferred_relays`")]
    fn preffered_relays(&self, relays: &[&str]) -> Result<nostro2::NostrNote, Nip17Error> {
        self.preferred_relays(relays)
    }
}

impl<T: crate::nip_59::Nip59 + ?Sized> Nip17 for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{nip_59::Nip59, tests::NipTester};
    use nostro2::{NostrEvent, NostrKeypair, NostrSigner};
    #[test]
    fn test_nip_17() {
        let keys = NipTester::generate();
        let recipient = NipTester::generate();
        let dm = "Hello, world!";
        let sealed_dm = keys.private_dm(dm, &recipient.public_key()).unwrap();
        assert_eq!(sealed_dm.kind, 1059);
        assert_ne!(sealed_dm.content, dm);
        let received_dm = recipient.rumor(&sealed_dm).unwrap();
        assert_eq!(received_dm.content, dm);
        assert_eq!(received_dm.kind, 14);
    }
    /// NIP-17 defines the conversation by the rumor's author plus its `p`
    /// tags, and `.content` is the message itself. A rumor with no recipient
    /// tag names no conversation, and a timestamp two days in the past is not
    /// the message's send time.
    #[test]
    fn a_private_dm_rumor_carries_its_recipient_and_time() {
        let keys = NipTester::generate();
        let recipient = NipTester::generate();
        let recipient_pk = recipient.public_key();

        let before = NipTester::now();
        let wrap = keys.private_dm("hello", &recipient_pk).unwrap();
        let rumor = recipient.rumor(&wrap).unwrap();

        assert_eq!(rumor.kind, 14);
        assert_eq!(rumor.content, "hello");
        assert_eq!(
            rumor.tags.find_tags("p"),
            vec![recipient_pk],
            "the rumor must p-tag its recipient"
        );
        assert!(
            rumor.created_at >= before,
            "the rumor carries the real send time, not a jittered one"
        );

        // The wrapper is still jittered into the past, which is what hides
        // the send time from a relay.
        assert!(wrap.created_at <= before);
    }

    /// NIP-17 wants one `["relay", url]` row per relay. Packing several URLs
    /// into one row is a different wire object; `find_tags` flattens every
    /// value cell, so only an exact row check catches it.
    #[test]
    fn preferred_relays_emit_one_row_each() {
        let keys = NipTester::generate();
        let relays = ["wss://one.example", "wss://two.example"];
        let note = keys.preferred_relays(&relays).unwrap();

        let rows: Vec<&[String]> = note.tags.iter().collect();
        assert_eq!(rows.len(), 2, "expected one row per relay, got {rows:?}");
        for (row, url) in rows.iter().zip(relays) {
            assert_eq!(row.len(), 2, "a relay row is [\"relay\", url]: {row:?}");
            assert_eq!(row[0], "relay");
            assert_eq!(row[1], url);
        }
        assert!(
            note.created_at > 0,
            "a replaceable list needs a real timestamp to win against an older one"
        );
    }

    #[test]
    fn test_nip_17_preffered_relays() {
        let keys = NipTester::generate();
        let relays = vec!["wss://relay1.com", "wss://relay2.com"];
        let note = keys.preferred_relays(&relays).unwrap();
        assert!(note.verify());
        assert_eq!(note.kind, 10050);
        let tags = note.tags.find_tags("relay");
        assert_eq!(tags.len(), relays.len());
        assert!(tags.contains(&"wss://relay1.com".to_string()));
        assert!(tags.contains(&"wss://relay2.com".to_string()));
    }
    #[test]
    fn error_display_covers_all_variants() {
        for err in &[
            Nip17Error::SigningError(nostro2::errors::NostrErrors::MissingId),
            Nip17Error::Nip44Error(crate::Nip44Error::SharedSecretError),
            Nip17Error::ParseError("bad input".into()),
            Nip17Error::Nip59Error(crate::Nip59Error::SigningError),
        ] {
            assert!(!format!("{err}").is_empty());
        }
    }
}
