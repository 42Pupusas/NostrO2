//! NIP-104 — Invite layer (session bootstrap).
//!
//! Note: `inviter` / `invitee` differ by two letters by nature; renaming them
//! for `clippy::similar_names` would only hurt readability against the
//! reference implementation, so it is allowed module-wide below.
//!
//! The double ratchet in [`crate::nip_104`] establishes *forward-secret*
//! messaging **once both sides share a session**. This module is the
//! key-exchange that gets them there: a native port of the reference
//! `Invite` / `inviteUtils` from
//! [`mmalmi/nostr-double-ratchet`](https://github.com/mmalmi/nostr-double-ratchet)
//! (what `chat.iris.to` runs).
//!
//! ## The handshake
//!
//! An **inviter** publishes (or QR/URL-shares) an [`Invite`]: an ephemeral
//! pubkey plus a random 32-byte *shared secret* (the "link"). An **invitee**
//! scans it and calls [`Invite::accept`], producing
//!
//! 1. a fresh [`Session`](crate::nip_104::Session) (initiator side), and
//! 2. a signed **invite-response** event (kind
//!    [`INVITE_RESPONSE_KIND`]) to publish back.
//!
//! The inviter consumes that event with [`Invite::receive`] to build the
//! mirror-image responder session. From there, [`crate::nip_104`] takes over.
//!
//! ## Why three encryption layers
//!
//! The response wraps the invitee's session key three times, exactly as the
//! reference does — each layer defends a distinct threat:
//!
//! | Layer | Key | Purpose |
//! |-------|-----|---------|
//! | inner DH | ECDH(invitee-id, inviter-id) | authenticates the invitee to the inviter |
//! | shared-secret | the link secret (raw conv-key) | proves possession of the invite |
//! | envelope | ECDH(random, inviter-ephemeral) | hides the invitee from anyone else holding the link |
//!
//! Forward secrecy survives compromise of *either* long-term identity key
//! *and* the link, as long as the per-session keys stay secret.
#![allow(clippy::similar_names)]

use super::{Nip104Crypto, Nip104Error, Session};
use crate::Nip44;
use nostro2_traits::{NostrKeypair, SignerError, hex::Hexable as _};
use zeroize::Zeroize;

type Result<T> = std::result::Result<T, Nip104Error>;

/// Nostr event kind for a published invite (parameterized replaceable),
/// matching the reference `INVITE_EVENT_KIND`.
pub const INVITE_EVENT_KIND: u32 = 30078;

/// Nostr event kind for an invite *response* (the gift-wrapped acceptance),
/// matching the reference `INVITE_RESPONSE_KIND`.
pub const INVITE_RESPONSE_KIND: u32 = 1059;

/// Inner authenticated payload: the invitee's session pubkey plus, for
/// multi-device users, their owner/identity pubkey. camelCase to match
/// the reference JSON byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "bourne",
    derive(json_bourne::FromJson, json_bourne::ToJson)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
struct AcceptPayload {
    #[cfg_attr(feature = "bourne", bourne(rename = "sessionKey"))]
    #[cfg_attr(feature = "serde", serde(rename = "sessionKey"))]
    session_key: String,
    #[cfg_attr(feature = "bourne", bourne(rename = "ownerPublicKey"))]
    #[cfg_attr(feature = "bourne", bourne(skip_if_none))]
    #[cfg_attr(feature = "serde", serde(rename = "ownerPublicKey"))]
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none", default))]
    owner_public_key: Option<String>,
}

/// The unsigned inner event carried inside the envelope. Mirrors the
/// reference's `{ pubkey, content, created_at }` shape — `pubkey` is the
/// invitee's identity key (which doubles as their device id).
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "bourne",
    derive(json_bourne::FromJson, json_bourne::ToJson)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
struct InnerEvent {
    pubkey: String,
    content: String,
    created_at: i64,
}

impl std::fmt::Debug for InnerEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InnerEvent")
            .field("pubkey", &self.pubkey)
            .field("content", &crate::redact::Secret)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// What [`Invite::receive`] recovers from an accepted invite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteResponse {
    /// The invitee's identity public key (also their device id).
    pub invitee_identity: String,
    /// The invitee's session public key (the ratchet's first DH key).
    pub invitee_session_pubkey: String,
    /// The invitee's owner/Nostr identity pubkey, when supplied.
    pub owner_public_key: Option<String>,
}

/// A double-ratchet invite: the inviter's ephemeral pubkey and the shared
/// "link" secret. The ephemeral *secret* is present only on the inviter's own
/// copy (it is needed to receive responses).
#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    /// Inviter's ephemeral public key (x-only hex).
    pub inviter_ephemeral_pubkey: String,
    /// 32-byte shared secret / link (hex).
    pub shared_secret: String,
    /// Inviter's identity public key (x-only hex).
    pub inviter: String,
    /// Inviter's ephemeral secret key (hex) — present only on the inviter side.
    pub inviter_ephemeral_privkey: Option<String>,
    /// Optional device id (the `d`-tag suffix on a published invite).
    pub device_id: Option<String>,
}

impl std::fmt::Debug for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invite")
            .field("inviter_ephemeral_pubkey", &self.inviter_ephemeral_pubkey)
            .field("shared_secret", &crate::redact::Secret)
            .field("inviter", &self.inviter)
            .field(
                "inviter_ephemeral_privkey",
                &crate::redact::OptionalSecret(self.inviter_ephemeral_privkey.is_some()),
            )
            .field("device_id", &self.device_id)
            .finish()
    }
}

/// Scrub the ephemeral secret (when present) on drop. `shared_secret` is not
/// a long-term key but is sensitive too, so it is wiped alongside it.
impl Drop for Invite {
    fn drop(&mut self) {
        if let Some(sk) = self.inviter_ephemeral_privkey.as_mut() {
            sk.zeroize();
        }
        self.shared_secret.zeroize();
    }
}

impl Invite {
    /// Mint a fresh invite for `inviter` (their identity pubkey). Generates a
    /// new ephemeral keypair and a random 32-byte shared secret. The returned
    /// invite holds the ephemeral secret, so keep it private — share only
    /// [`Self::to_url`] / [`Self::to_event`] output.
    ///
    /// # Errors
    /// Propagates keypair construction failure.
    pub fn create_new<K: NostrKeypair>(inviter: &str, device_id: Option<&str>) -> Result<Self> {
        let ephemeral = K::generate();
        let mut secret = zeroize::Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *secret)
            .map_err(|e| Nip104Error::Signer(SignerError::Backend(format!("getrandom: {e}"))))?;
        Ok(Self {
            inviter_ephemeral_pubkey: ephemeral.public_key(),
            shared_secret: secret.to_hex(),
            inviter: inviter.to_owned(),
            inviter_ephemeral_privkey: Some(ephemeral.secret_key()),
            device_id: device_id.map(str::to_owned),
        })
    }

    /// Render the shareable URL. Invite parameters live in the URL **hash**
    /// (`#…`) so they never reach the server — matching the reference's
    /// `getUrl`. `root` is the app origin, e.g. `https://chat.iris.to`.
    ///
    /// The JSON is written by hand rather than serialized so the field order
    /// and the absence of the legacy alias match the reference's output
    /// byte-for-byte; [`super::InviteUrlPayload`] reads it back.
    #[must_use]
    pub fn to_url(&self, root: &str) -> String {
        let json = format!(
            r#"{{"inviter":"{}","ephemeralKey":"{}","sharedSecret":"{}"}}"#,
            self.inviter, self.inviter_ephemeral_pubkey, self.shared_secret
        );
        format!("{root}#{}", Self::urlencode(&json))
    }

    /// Parse an invite from a shared URL (data in the `#` hash).
    ///
    /// The fragment is parsed as JSON through [`super::InviteUrlPayload`],
    /// which also checks that each field can be the 32-byte key it claims to
    /// be, so a malformed invite is refused here rather than downstream.
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if the hash is missing, not valid JSON,
    /// missing a required field, or carries a malformed key.
    pub fn from_url(url: &str) -> Result<Self> {
        let hash = url
            .split_once('#')
            .map(|(_, h)| h)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| Nip104Error::InvalidInvite("no invite data in URL hash".into()))?;
        let decoded = Self::urldecode(hash);
        let payload = super::InviteUrlPayload::parse(&decoded)?;
        Ok(Self {
            inviter_ephemeral_pubkey: payload.ephemeral()?.to_owned(),
            shared_secret: payload.shared_secret.clone(),
            inviter: payload.inviter,
            inviter_ephemeral_privkey: None,
            device_id: None,
        })
    }

    /// Build the published invite event (kind [`INVITE_EVENT_KIND`]). The
    /// caller signs it with the inviter's identity key.
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if no `device_id` is set.
    pub fn to_event(&self, created_at: i64) -> Result<nostro2::NostrNote> {
        let device_id = self
            .device_id
            .as_deref()
            .ok_or_else(|| Nip104Error::InvalidInvite("device id required".into()))?;
        let mut tags = nostro2::NostrTags::new();
        tags.add_custom_tag("ephemeralKey", &self.inviter_ephemeral_pubkey);
        tags.add_custom_tag("sharedSecret", &self.shared_secret);
        tags.add_custom_tag("d", &format!("double-ratchet/invites/{device_id}"));
        tags.add_custom_tag("l", "double-ratchet/invites");
        Ok(nostro2::NostrNote {
            kind: INVITE_EVENT_KIND,
            pubkey: self.inviter.clone(),
            content: String::new(),
            created_at,
            tags,
            ..Default::default()
        })
    }

    /// Parse and verify a published invite event (kind [`INVITE_EVENT_KIND`]).
    /// The resulting invite has no ephemeral secret (receive-side use only via
    /// the inviter's own copy).
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] on wrong kind, bad signature, or missing
    /// tags.
    pub fn from_event(event: &nostro2::NostrNote) -> Result<Self> {
        use nostro2::NostrEvent as _;
        if event.kind != INVITE_EVENT_KIND {
            return Err(Nip104Error::InvalidInvite("wrong kind".into()));
        }
        if !event.verify() {
            return Err(Nip104Error::InvalidInvite("bad signature".into()));
        }
        let ephemeral = Self::first_tag(event, "ephemeralKey")
            .ok_or_else(|| Nip104Error::InvalidInvite("missing ephemeralKey".into()))?;
        let shared = Self::first_tag(event, "sharedSecret")
            .ok_or_else(|| Nip104Error::InvalidInvite("missing sharedSecret".into()))?;
        // device id is the third segment of `double-ratchet/invites/<id>`.
        let device_id = Self::first_tag(event, "d")
            .and_then(|d| d.split('/').nth(2).map(str::to_owned))
            .filter(|id| id != "public");
        Ok(Self {
            inviter_ephemeral_pubkey: ephemeral,
            shared_secret: shared,
            inviter: event.pubkey.clone(),
            inviter_ephemeral_privkey: None,
            device_id,
        })
    }

    /// **Invitee side.** Accept this invite: create the initiator session and
    /// the signed response event to publish back to the inviter.
    ///
    /// `invitee` is the invitee's *identity* keypair (used to authenticate via
    /// the inner DH layer and as the inner event's `pubkey`). `owner_pubkey`
    /// is the optional multi-device owner key. `created_at` stamps the events.
    ///
    /// Returns the new [`Session`] and a signed kind-[`INVITE_RESPONSE_KIND`]
    /// event. Publish the event; keep (and [`apply`](Session::apply)-drive)
    /// the session.
    ///
    /// # Errors
    /// Propagates key, NIP-44, and signing failures.
    pub fn accept<K: NostrKeypair>(
        &self,
        invitee: &K,
        owner_pubkey: Option<&str>,
        created_at: i64,
    ) -> Result<(Session<K>, nostro2::NostrNote)> {
        let shared_secret = K::decode_hex_32(&self.shared_secret)?;
        let their_ephemeral = K::decode_hex_32(&self.inviter_ephemeral_pubkey)?;

        // Fresh per-session keypair; its secret seeds the initiator ratchet.
        let session_kp = K::generate();
        let session = Session::<K>::new_initiator(
            &their_ephemeral,
            &zeroize::Zeroizing::new(session_kp.secret_bytes()),
            &shared_secret,
        )?;

        // Layer 1 (inner DH): authenticate the invitee to the inviter.
        let payload = AcceptPayload {
            session_key: session_kp.public_key(),
            owner_public_key: owner_pubkey.map(str::to_owned),
        };
        let payload_json = crate::json::NipJson::to_string(&payload)?;
        let dh_encrypted = invitee
            .nip_44_encrypt(&payload_json, &self.inviter)?
            .into_owned();

        // Layer 2 (shared secret): prove possession of the link.
        let inner_content = K::encrypt_with_message_key(&shared_secret, dh_encrypted.as_bytes())?;
        let inner_event = InnerEvent {
            pubkey: invitee.public_key(),
            content: inner_content,
            created_at,
        };
        let inner_json = crate::json::NipJson::to_string(&inner_event)?;

        // Layer 3 (envelope): hide the invitee behind a random sender.
        let random_sender = K::generate();
        let envelope_content = random_sender
            .nip_44_encrypt(&inner_json, &self.inviter_ephemeral_pubkey)?
            .into_owned();
        let mut tags = nostro2::NostrTags::new();
        tags.add_pubkey_tag(&self.inviter_ephemeral_pubkey, None);
        let mut envelope = nostro2::NostrNote {
            kind: INVITE_RESPONSE_KIND,
            content: envelope_content,
            created_at,
            tags,
            ..Default::default()
        };
        envelope
            .sign_with(&random_sender)
            .map_err(|_| Nip104Error::Signer(SignerError::InvalidSignature))?;

        Ok((session, envelope))
    }

    /// **Inviter side.** Consume an accepted invite-response event and build
    /// the mirror responder session.
    ///
    /// `event` is the kind-[`INVITE_RESPONSE_KIND`] envelope the invitee
    /// published. `inviter_identity` is the inviter's *identity* keypair (for
    /// the inner DH layer). This invite must carry its ephemeral secret
    /// ([`create_new`](Self::create_new) provides it).
    ///
    /// Returns the responder [`Session`] and the decoded [`InviteResponse`]
    /// (whose `invitee_identity` names the peer).
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] on wrong kind / bad signature / missing
    /// ephemeral secret, plus any crypto failure.
    pub fn receive<K: NostrKeypair>(
        &self,
        event: &nostro2::NostrNote,
        inviter_identity: &K,
    ) -> Result<(Session<K>, InviteResponse)> {
        use nostro2::NostrEvent as _;
        if event.kind != INVITE_RESPONSE_KIND {
            return Err(Nip104Error::InvalidInvite("wrong kind".into()));
        }
        if !event.verify() {
            return Err(Nip104Error::InvalidInvite("bad signature".into()));
        }
        let ephemeral_sk = self
            .inviter_ephemeral_privkey
            .as_deref()
            .ok_or_else(|| Nip104Error::InvalidInvite("ephemeral secret unavailable".into()))?;
        let ephemeral_kp = K::from_secret_bytes(&*K::decode_hex_32(ephemeral_sk)?)?;
        let shared_secret = K::decode_hex_32(&self.shared_secret)?;

        // Peel layer 3: ephemeral × random-sender.
        let inner_json = ephemeral_kp.nip_44_decrypt(&event.content, &event.pubkey)?;
        let inner_event: InnerEvent = crate::json::NipJson::parse_str(&inner_json)?;
        let invitee_identity = inner_event.pubkey;

        // Peel layer 2: the raw shared secret.
        let dh_encrypted_bytes = K::decrypt_with_message_key(&shared_secret, &inner_event.content)?;
        let dh_encrypted = String::from_utf8(dh_encrypted_bytes)?;

        // Peel layer 1: inviter-id × invitee-id DH.
        let payload_json = inviter_identity.nip_44_decrypt(&dh_encrypted, &invitee_identity)?;
        let payload: AcceptPayload = crate::json::NipJson::parse_str(&payload_json)?;

        let their_session = K::decode_hex_32(&payload.session_key)?;
        let session = Session::<K>::new_responder(
            &their_session,
            &zeroize::Zeroizing::new(ephemeral_kp.secret_bytes()),
            &shared_secret,
        )?;

        Ok((
            session,
            InviteResponse {
                invitee_identity,
                invitee_session_pubkey: payload.session_key,
                owner_public_key: payload.owner_public_key,
            },
        ))
    }
}

// ── Helpers ───────────────────────────────────────────────────────────

impl Invite {
    /// First value of the first tag named `name`.
    fn first_tag(event: &nostro2::NostrNote, name: &str) -> Option<String> {
        event
            .tags
            .iter()
            .find(|row| row.first().is_some_and(|t| t == name))
            .and_then(|row| row.get(1).cloned())
    }

    /// Percent-encode the characters the invite hash JSON can contain that are
    /// unsafe in a URL fragment. Conservative but sufficient (and
    /// [`urldecode`](Self::urldecode) inverts it).
    fn urlencode(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char);
                }
                other => {
                    const HEX: &[u8; 16] = b"0123456789ABCDEF";
                    out.push('%');
                    out.push(HEX[(other >> 4) as usize] as char);
                    out.push(HEX[(other & 0xf) as usize] as char);
                }
            }
        }
        out
    }

    /// Inverse of [`urlencode`](Self::urlencode).
    fn urldecode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                // `to_digit(16)` only ever yields 0..=15, so these casts never
                // truncate; done on individual nibbles (not a `str` byte
                // range) so a `%` next to a multi-byte UTF-8 char can never
                // land mid-codepoint and panic.
                let hi = (bytes[i + 1] as char)
                    .to_digit(16)
                    .and_then(|d| u8::try_from(d).ok());
                let lo = (bytes[i + 2] as char)
                    .to_digit(16)
                    .and_then(|d| u8::try_from(d).ok());
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Concrete-typed `public_key()` calls below need the trait in scope; the
    // library code reaches it through the `NostrKeypair: NostrSigner` bound.
    use nostro2_traits::NostrSigner as _;

    type K = crate::tests::NipTester;

    fn ident(seed: u8) -> K {
        K::from_secret_bytes(&[seed; 32]).unwrap()
    }

    #[test]
    fn full_invite_handshake_bootstraps_a_session() {
        let inviter_id = ident(0xA1);
        let invitee_id = ident(0xB2);

        // Inviter mints an invite (holds the ephemeral secret).
        let invite = Invite::create_new::<K>(&inviter_id.public_key(), Some("dev1")).unwrap();
        assert!(invite.inviter_ephemeral_privkey.is_some());

        // Invitee accepts -> initiator session + response event.
        let (mut invitee_session, response) = invite
            .accept::<K>(&invitee_id, None, 1_700_000_000)
            .unwrap();
        assert_eq!(response.kind, INVITE_RESPONSE_KIND);

        // Inviter receives -> responder session + invitee identity.
        let (mut inviter_session, recovered) = invite.receive::<K>(&response, &inviter_id).unwrap();
        assert_eq!(recovered.invitee_identity, invitee_id.public_key());

        // The two sessions must now actually talk. Invitee (initiator) sends first.
        let (s1, env) = invitee_session.plan_send(b"hello inviter").unwrap();
        invitee_session.apply(s1);
        let (s2, pt) = inviter_session.plan_receive(&env).unwrap();
        inviter_session.apply(s2);
        assert_eq!(pt, b"hello inviter");

        // And the reply direction works too.
        let (s3, env2) = inviter_session.plan_send(b"hello invitee").unwrap();
        inviter_session.apply(s3);
        let (s4, pt2) = invitee_session.plan_receive(&env2).unwrap();
        invitee_session.apply(s4);
        assert_eq!(pt2, b"hello invitee");
    }

    /// An invite carries the link secret and (inviter-side) the ephemeral
    /// secret; neither may reach a log. The invitee's session material behind
    /// the manager must stay redacted too.
    #[test]
    fn debug_never_renders_invite_secrets() {
        let inviter_id = ident(0x71);
        let invitee_id = ident(0x72);

        let invite = Invite::create_new::<K>(&inviter_id.public_key(), Some("dev1")).unwrap();
        let shared_secret = invite.shared_secret.clone();
        let ephemeral_secret = invite
            .inviter_ephemeral_privkey
            .clone()
            .expect("inviter copy holds the ephemeral secret");

        let (session, response) = invite
            .accept::<K>(&invitee_id, None, 1_700_000_000)
            .unwrap();

        let rendered = format!("{invite:?}{session:?}");
        for secret in [&shared_secret, &ephemeral_secret] {
            assert!(
                !rendered.contains(secret.as_str()),
                "Debug leaked an invite secret: {rendered}"
            );
        }
        assert!(rendered.contains("<redacted>"), "got {rendered}");
        // The public ephemeral key is routing data and must stay legible.
        assert!(rendered.contains(&invite.inviter_ephemeral_pubkey));

        // The response envelope is public wire data, but the inner event's
        // encrypted content must not be echoed through a Debug render.
        let inner = InnerEvent {
            pubkey: invitee_id.public_key(),
            content: response.content.clone(),
            created_at: 1_700_000_000,
        };
        let inner_rendered = format!("{inner:?}");
        assert!(!inner_rendered.contains(response.content.as_str()));
        assert!(inner_rendered.contains(&invitee_id.public_key()));
    }

    #[test]
    fn owner_pubkey_round_trips() {
        let inviter_id = ident(0x11);
        let invitee_id = ident(0x22);
        let owner = ident(0x33).public_key();

        let invite = Invite::create_new::<K>(&inviter_id.public_key(), None).unwrap();
        let (_s, response) = invite
            .accept::<K>(&invitee_id, Some(&owner), 1_700_000_000)
            .unwrap();
        let (_session, recovered) = invite.receive::<K>(&response, &inviter_id).unwrap();
        assert_eq!(recovered.owner_public_key.as_deref(), Some(owner.as_str()));
    }

    #[test]
    fn wrong_identity_key_cannot_receive() {
        let inviter_id = ident(0x44);
        let invitee_id = ident(0x55);
        let impostor = ident(0x66);

        let invite = Invite::create_new::<K>(&inviter_id.public_key(), None).unwrap();
        let (_s, response) = invite
            .accept::<K>(&invitee_id, None, 1_700_000_000)
            .unwrap();

        // Same ephemeral secret (so the envelope opens), but the wrong identity
        // key fails the inner DH layer.
        assert!(invite.receive::<K>(&response, &impostor).is_err());
    }

    #[test]
    fn invite_event_round_trips() {
        let inviter_id = ident(0x77);
        let invite = Invite::create_new::<K>(&inviter_id.public_key(), Some("dev9")).unwrap();
        let mut event = invite.to_event(1_700_000_000).unwrap();
        event.sign_with(&inviter_id).unwrap();

        let parsed = Invite::from_event(&event).unwrap();
        assert_eq!(
            parsed.inviter_ephemeral_pubkey,
            invite.inviter_ephemeral_pubkey
        );
        assert_eq!(parsed.shared_secret, invite.shared_secret);
        assert_eq!(parsed.inviter, inviter_id.public_key());
        assert_eq!(parsed.device_id.as_deref(), Some("dev9"));
    }

    #[test]
    fn url_round_trips() {
        let inviter_id = ident(0x88);
        let invite = Invite::create_new::<K>(&inviter_id.public_key(), None).unwrap();
        let url = invite.to_url("https://chat.iris.to");
        let parsed = Invite::from_url(&url).unwrap();
        assert_eq!(parsed.inviter, invite.inviter);
        assert_eq!(
            parsed.inviter_ephemeral_pubkey,
            invite.inviter_ephemeral_pubkey
        );
        assert_eq!(parsed.shared_secret, invite.shared_secret);
    }

    #[test]
    fn tampered_envelope_rejected() {
        let inviter_id = ident(0x99);
        let invitee_id = ident(0xAA);
        let invite = Invite::create_new::<K>(&inviter_id.public_key(), None).unwrap();
        let (_s, mut response) = invite
            .accept::<K>(&invitee_id, None, 1_700_000_000)
            .unwrap();
        response.content.push('A'); // breaks the signature
        assert!(invite.receive::<K>(&response, &inviter_id).is_err());
    }

    // ── Adversarial ───────────────────────────────────────────

    /// An attacker who knows the inviter's ephemeral pubkey but **not** the
    /// shared link secret cannot forge an acceptance: the inviter's copy holds
    /// the true secret, so layer-2 decryption of a wrong-secret response fails.
    #[test]
    fn wrong_shared_secret_cannot_accept() {
        let inviter_id = ident(0x12);
        let invitee_id = ident(0x34);

        let real = Invite::create_new::<K>(&inviter_id.public_key(), None).unwrap();
        // Forge an invite with the same ephemeral pubkey but a different link.
        let mut forged = real.clone();
        forged.shared_secret = [0xEE_u8; 32].to_hex();

        // Invitee accepts the *forged* link…
        let (_s, response) = forged
            .accept::<K>(&invitee_id, None, 1_700_000_000)
            .unwrap();
        // …but the inviter peels with the *real* secret → layer-2 mismatch.
        assert!(real.receive::<K>(&response, &inviter_id).is_err());
    }

    /// `receive` on a non-response event kind is rejected before any crypto.
    #[test]
    fn receive_wrong_kind_rejected() {
        let inviter_id = ident(0x56);
        let invite = Invite::create_new::<K>(&inviter_id.public_key(), None).unwrap();
        let mut note = nostro2::NostrNote {
            kind: INVITE_RESPONSE_KIND + 1,
            content: "x".into(),
            ..Default::default()
        };
        note.sign_with(&inviter_id).unwrap();
        assert!(matches!(
            invite.receive::<K>(&note, &inviter_id),
            Err(Nip104Error::InvalidInvite(_))
        ));
    }

    /// A parsed-from-event invite (the public, ephemeral-secret-less copy)
    /// cannot `receive` — only the inviter's minting copy holds the secret.
    #[test]
    fn receive_without_ephemeral_secret_rejected() {
        let inviter_id = ident(0x78);
        let invitee_id = ident(0x9A);
        let invite = Invite::create_new::<K>(&inviter_id.public_key(), Some("dev")).unwrap();
        let (_s, response) = invite
            .accept::<K>(&invitee_id, None, 1_700_000_000)
            .unwrap();

        // Round-trip through a published event strips the ephemeral secret.
        let mut ev = invite.to_event(1_700_000_000).unwrap();
        ev.sign_with(&inviter_id).unwrap();
        let public_copy = Invite::from_event(&ev).unwrap();
        assert!(public_copy.inviter_ephemeral_privkey.is_none());

        assert!(matches!(
            public_copy.receive::<K>(&response, &inviter_id),
            Err(Nip104Error::InvalidInvite(_))
        ));
    }

    /// Malformed invite URLs (no hash, empty hash, junk) are clean errors.
    #[test]
    fn malformed_urls_rejected() {
        assert!(Invite::from_url("https://chat.iris.to").is_err());
        assert!(Invite::from_url("https://chat.iris.to#").is_err());
        assert!(Invite::from_url("not-a-url").is_err());
        // Hash present but missing required fields.
        assert!(Invite::from_url("https://x#%7B%22inviter%22%3A%22ab%22%7D").is_err());
    }

    /// The hash was once read with substring searches, which accepted a
    /// fragment that was not JSON and never checked that a field could be the
    /// key it claimed to be.
    #[test]
    fn a_hash_that_is_not_a_valid_invite_object_is_rejected() {
        let key = "4f6ddf3e79731d1b7039e28feb394e41e9117c93e383d31e8b88719095c6b17d";

        let url = |body: &str| format!("https://x#{}", Invite::urlencode(body));

        // A well-formed invite still parses, so the cases below fail for the
        // reason under test rather than because the shape is wrong.
        let good = format!(
            r#"{{"inviter":"{key}","ephemeralKey":"{key}","sharedSecret":"{key}"}}"#
        );
        assert!(Invite::from_url(&url(&good)).is_ok());

        // Not JSON, but every key name is present.
        let not_json = format!(r#"inviter"{key}" ephemeralKey"{key}" sharedSecret"{key}""#);
        assert!(Invite::from_url(&url(&not_json)).is_err());

        // Well-formed JSON whose values cannot be 32-byte keys.
        let short = r#"{"inviter":"ab","ephemeralKey":"cd","sharedSecret":"ef"}"#;
        assert!(Invite::from_url(&url(short)).is_err());

        let non_hex = format!(
            r#"{{"inviter":"{key}","ephemeralKey":"{key}","sharedSecret":"{}"}}"#,
            "z".repeat(64)
        );
        assert!(Invite::from_url(&url(&non_hex)).is_err());
    }

    // A '%' escape whose two "hex" bytes straddle a multi-byte UTF-8
    // character must not panic (urldecode used to slice `str` byte ranges
    // that could land mid-codepoint). Malformed input is simply a clean
    // parse error, never a crash.
    #[test]
    fn urldecode_does_not_panic_on_non_ascii_after_percent() {
        assert!(Invite::from_url("https://x#%a\u{e9}").is_err());
        assert!(Invite::from_url("https://x#%\u{20ac}").is_err());
        assert!(Invite::from_url("https://x#abc%").is_err());
        assert!(Invite::from_url("https://x#abc%a").is_err());
    }

    /// `from_event` rejects an unsigned / wrong-kind / tagless invite event.
    #[test]
    fn from_event_validates() {
        let inviter_id = ident(0xBC);
        // Wrong kind.
        let mut wrong = nostro2::NostrNote {
            kind: INVITE_EVENT_KIND + 1,
            pubkey: inviter_id.public_key(),
            ..Default::default()
        };
        wrong.sign_with(&inviter_id).unwrap();
        assert!(Invite::from_event(&wrong).is_err());

        // Right kind, but unsigned (id/sig absent) → verify() fails.
        let invite = Invite::create_new::<K>(&inviter_id.public_key(), Some("d")).unwrap();
        let unsigned = invite.to_event(1_700_000_000).unwrap();
        assert!(Invite::from_event(&unsigned).is_err());
    }

    /// Two invitees accepting the *same* public invite get independent
    /// sessions; the inviter recovers each distinctly and neither response is
    /// interchangeable.
    #[test]
    fn two_invitees_one_invite_are_independent() {
        let inviter_id = ident(0xC1);
        let alice = ident(0xC2);
        let bob = ident(0xC3);
        let invite = Invite::create_new::<K>(&inviter_id.public_key(), None).unwrap();

        let (_sa, ra) = invite.accept::<K>(&alice, None, 1_700_000_000).unwrap();
        let (_sb, rb) = invite.accept::<K>(&bob, None, 1_700_000_000).unwrap();

        let (_s1, rec_a) = invite.receive::<K>(&ra, &inviter_id).unwrap();
        let (_s2, rec_b) = invite.receive::<K>(&rb, &inviter_id).unwrap();
        assert_eq!(rec_a.invitee_identity, alice.public_key());
        assert_eq!(rec_b.invitee_identity, bob.public_key());
        assert_ne!(rec_a.invitee_session_pubkey, rec_b.invitee_session_pubkey);
    }
}
