//! NIP-104 — Session manager (multi-device fan-out).
//!
//! [`crate::nip_104`] gives a single 1:1 [`Session`]; [`crate::nip_104::Invite`]
//! bootstraps one from a QR/URL/event. Real chat clients juggle *many*
//! sessions at once: a peer may run several devices, and each device is a
//! separate ratchet. This module is the routing layer that sits on top —
//! a dependency-light, synchronous distillation of the reference
//! `SessionManager` from `mmalmi/nostr-double-ratchet`.
//!
//! The reference class also owns storage adapters, async pub/sub, message
//! queues, receipts and expiration policy — all *runtime* concerns an
//! application supplies. What is portable (and interop-critical) is the pure
//! state machine:
//!
//! * **track** sessions keyed by `(peer, device)`,
//! * **route** an inbound kind-1060 event to whichever session can decrypt it,
//! * **fan out** an outbound message to *every* device a peer has, and
//! * **bootstrap** new sessions from invites.
//!
//! Everything here is in-memory and side-effect free: methods return the
//! events to publish (or the message decrypted), leaving transport, storage
//! and scheduling to the caller. That keeps it `no_std`-friendly in spirit and
//! trivially testable without a relay.
//!
//! ```ignore
//! let mut alice = SessionManager::new(alice_identity);
//! let response = alice.accept_invite(&bobs_invite, None, now)?; // publish it
//! // …bob calls receive_invite_response with the same event…
//! for event in alice.send(&bob_pubkey, b"hi", now)? { publish(event); }
//! if let Some(msg) = alice.process_event(&incoming) { /* msg.plaintext */ }
//! ```

use std::collections::{BTreeMap, BTreeSet};

use super::{GrantPolicy, Invite, MESSAGE_EVENT_KIND, Nip104Error, OwnerAttestation, Session};
use nostro2_traits::NostrKeypair;

type Result<T> = std::result::Result<T, Nip104Error>;

/// A message successfully decrypted by [`SessionManager::process_event`].
#[derive(Clone, PartialEq, Eq)]
pub struct ReceivedMessage {
    /// The peer (owner) public key the session belongs to.
    pub peer: String,
    /// The specific device id (device identity pubkey) that sent it.
    pub device_id: String,
    /// The decrypted plaintext.
    pub plaintext: Vec<u8>,
}

impl std::fmt::Debug for ReceivedMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceivedMessage")
            .field("peer", &self.peer)
            .field("device_id", &self.device_id)
            .field("plaintext", &crate::redact::Plaintext(self.plaintext.len()))
            .finish()
    }
}

/// All sessions we hold for a single peer, one per device.
#[derive(Clone)]
struct PeerRecord<K: NostrKeypair> {
    devices: BTreeMap<String, Session<K>>,
}

/// Written by hand rather than derived so the impl does not demand
/// `K: Debug`, which would make redaction depend on the caller's key type.
impl<K: NostrKeypair> std::fmt::Debug for PeerRecord<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRecord")
            .field("devices", &self.devices)
            .finish()
    }
}

impl<K: NostrKeypair> Default for PeerRecord<K> {
    fn default() -> Self {
        Self {
            devices: BTreeMap::new(),
        }
    }
}

/// Identifies one session: its peer (owner) key and device id.
type SessionKey = (String, String);

/// Routes double-ratchet sessions across many peers and devices.
///
/// Generic over the in-process keypair `K` exactly like [`Session`], so it
/// works with the production `K256Keypair` and any test signer alike.
///
/// ## Inbound routing index
///
/// A naive router trial-decrypts an inbound event against every held session
/// — O(sessions) Schnorr verifies per event, which a stranger can weaponise.
/// Instead we keep `sender_index`: a map from each peer DH key a session will
/// accept (see [`Session::accepted_senders`]) to that session's
/// `(peer, device)`. Because DH ephemeral keys are globally unique, the map is
/// an *exact* index — a message's `sender` routes to at most one session in
/// O(log n), and a foreign sender misses instantly. The index is refreshed
/// from a session's accepted set whenever it is installed or advances on
/// receive.
#[derive(Clone)]
pub struct SessionManager<K: NostrKeypair> {
    identity: K,
    our_pubkey: String,
    peers: BTreeMap<String, PeerRecord<K>>,
    /// peer DH sender key (x-only hex) → the session that accepts it.
    sender_index: BTreeMap<String, SessionKey>,
    /// Canonical ids of invite responses already consumed.
    ///
    /// A handshake is single-use. A relay redelivering a response, or an
    /// attacker replaying one, would otherwise rebuild the initial responder
    /// state over a live ratchet — discarding its position, reopening the
    /// replay window, and breaking the conversation.
    ///
    /// Keyed on [`nostro2::NostrEventId`], not the id's hex text: an event id
    /// names 32 bytes and is not part of the signed preimage, so re-spelling it
    /// produces a still-valid event that a string-keyed set would not
    /// recognise as the response it already consumed.
    consumed_responses: BTreeSet<nostro2::NostrEventId>,
    /// `(owner, device)` → the cutoff instant of the newest revocation seen.
    ///
    /// Dropping the session is not enough on its own: the revoked device still
    /// holds its signed grant, and a grant is all an invite handshake asks
    /// for, so a manager that only forgot the session would re-file the device
    /// on the next handshake. Remembering the cutoff is what makes revocation
    /// stick.
    revocations: BTreeMap<SessionKey, i64>,
    /// When the owner grant backing each owner-grouped session lapses.
    ///
    /// A session opened under [`OwnerAttestation`] authorization inherits that
    /// grant's lifetime: the row here is re-checked at every clock-aware use
    /// ([`Self::process_event_at`], [`Self::send_at`],
    /// [`Self::recheck_grants_at`]), so a grant that lapses mid-conversation
    /// closes the session it opened instead of outliving its authorization.
    /// Sessions opened without an owner grant have no row and are not
    /// expiry-gated; revocation is the mechanism that ends those.
    grant_expiries: BTreeMap<SessionKey, i64>,
    /// What this consumer will accept in an owner grant.
    ///
    /// Held here rather than passed per call so the rules cannot drift between
    /// two handshake sites, and so tightening them is one assignment.
    grant_policy: GrantPolicy,
}

/// The identity keypair is never rendered: a manager is exactly the kind of
/// object an application logs wholesale when a session misbehaves.
impl<K: NostrKeypair> std::fmt::Debug for SessionManager<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionManager")
            .field("identity", &crate::redact::Secret)
            .field("our_pubkey", &self.our_pubkey)
            .field("peers", &self.peers)
            .field("sender_index", &self.sender_index)
            .field("consumed_responses", &self.consumed_responses.len())
            .field("revocations", &self.revocations)
            .field("grant_expiries", &self.grant_expiries.len())
            .field("grant_policy", &self.grant_policy)
            .finish()
    }
}

impl<K: NostrKeypair> SessionManager<K> {
    /// Create a manager owning our long-term `identity` keypair (used to
    /// authenticate invite handshakes).
    #[must_use]
    pub fn new(identity: K) -> Self {
        let our_pubkey = identity.public_key();
        Self {
            identity,
            our_pubkey,
            peers: BTreeMap::new(),
            sender_index: BTreeMap::new(),
            consumed_responses: BTreeSet::new(),
            revocations: BTreeMap::new(),
            grant_expiries: BTreeMap::new(),
            grant_policy: GrantPolicy::default(),
        }
    }

    /// Replace the rules applied to owner grants before they are honoured.
    ///
    /// A new manager starts at [`GrantPolicy::default`], which requires a
    /// bounded grant. Pass [`GrantPolicy::permissive`] to accept any validly
    /// signed grant, as this manager did before the policy existed.
    pub const fn set_grant_policy(&mut self, policy: GrantPolicy) {
        self.grant_policy = policy;
    }

    /// The rules currently applied to owner grants.
    #[must_use]
    pub const fn grant_policy(&self) -> GrantPolicy {
        self.grant_policy
    }

    /// Our identity public key (x-only hex).
    #[must_use]
    pub fn our_pubkey(&self) -> &str {
        &self.our_pubkey
    }

    /// Whether we currently hold at least one session with `peer`.
    #[must_use]
    pub fn has_session(&self, peer: &str) -> bool {
        self.peers.get(peer).is_some_and(|p| !p.devices.is_empty())
    }

    /// The peers (owner pubkeys) we hold sessions with, sorted.
    pub fn peers(&self) -> impl Iterator<Item = &String> {
        self.peers.keys()
    }

    /// The device ids we hold sessions with for `peer`, sorted.
    #[must_use]
    pub fn devices(&self, peer: &str) -> Vec<String> {
        self.peers
            .get(peer)
            .map(|p| p.devices.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Total number of sessions across all peers and devices.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.peers.values().map(|p| p.devices.len()).sum()
    }

    /// Number of rows in the inbound routing index.
    ///
    /// Exposed so a caller can assert the index does not outlive the sessions
    /// it points at: rows left behind by a removed session are never read
    /// (routing re-checks the session exists) but they accumulate, and the
    /// index is keyed by attacker-visible DH keys.
    #[must_use]
    pub fn routing_index_len(&self) -> usize {
        self.sender_index.len()
    }

    /// Install (or replace) a session for `(peer, device_id)` directly — for
    /// restoring persisted state or wiring an externally-bootstrapped session.
    pub fn install_session(&mut self, peer: &str, device_id: &str, session: Session<K>) {
        let slot = (peer.to_owned(), device_id.to_owned());
        // Drop any stale index rows pointing at this slot before we overwrite
        // it, then index the new session's accepted senders.
        self.forget_in_index(&slot);
        self.grant_expiries.remove(&slot);
        for sender in session.accepted_senders() {
            self.sender_index.insert(sender, slot.clone());
        }
        self.peers
            .entry(peer.to_owned())
            .or_default()
            .devices
            .insert(device_id.to_owned(), session);
    }

    /// Enumerate every held session as `((peer, device_id), &SessionState)`,
    /// in sorted `(peer, device)` order — the inverse of [`install_session`].
    ///
    /// Exposed for persistence: a caller can snapshot each session's
    /// [`SessionState`] (all-public, [`Session::from_state`]-restorable) and
    /// later replay them through [`install_session`] to revive the manager.
    pub fn sessions(&self) -> impl Iterator<Item = ((&str, &str), &super::SessionState)> {
        self.peers.iter().flat_map(|(peer, record)| {
            record
                .devices
                .iter()
                .map(move |(device, session)| ((peer.as_str(), device.as_str()), &session.state))
        })
    }

    /// Capture every session **and** the consumed-response history as one
    /// [`super::ManagerSnapshot`].
    ///
    /// Prefer this over [`Self::sessions`] for persistence. Saving sessions
    /// alone loses the record of which handshakes are spent, and a response
    /// replayed after a restart then resets a restored ratchet.
    #[must_use]
    pub fn snapshot(&self) -> super::ManagerSnapshot {
        super::ManagerSnapshot {
            sessions: self
                .sessions()
                .map(|((peer, device), state)| {
                    ((peer.to_owned(), device.to_owned()), state.clone())
                })
                .collect(),
            consumed_responses: self.consumed_responses.iter().copied().collect(),
            revocations: self
                .revocations
                .iter()
                .map(|(slot, cutoff)| (slot.clone(), *cutoff))
                .collect(),
            grants: self
                .grant_expiries
                .iter()
                .map(|(slot, expiry)| (slot.clone(), *expiry))
                .collect(),
        }
    }

    /// Rebuild a manager's sessions and handshake history from a
    /// [`super::ManagerSnapshot`]. The inverse of [`Self::snapshot`].
    ///
    /// Consumed responses are merged rather than replaced: a handshake that is
    /// spent in either the snapshot or this manager is spent in the result, so
    /// restoring can only ever narrow what a replay can do. Revocations merge
    /// the same way, by latest cutoff.
    ///
    /// Revocations are merged *before* the sessions are installed, and any
    /// session naming a revoked device is then dropped: restoring a snapshot
    /// taken before a revocation must not resurrect the session that
    /// revocation removed.
    pub fn restore(&mut self, snapshot: super::ManagerSnapshot) {
        for (slot, cutoff) in snapshot.revocations {
            let merged = self
                .revocations
                .get(&slot)
                .copied()
                .unwrap_or(i64::MIN)
                .max(cutoff);
            self.revocations.insert(slot, merged);
        }
        for ((peer, device), state) in snapshot.sessions {
            let slot = (peer.clone(), device.clone());
            if self.revocations.contains_key(&slot) {
                continue;
            }
            self.install_session(&peer, &device, Session::from_state(state));
            // Applied after install_session, which clears any superseded row:
            // the restored session carries the expiry of the grant it was
            // opened under, so a grant that lapsed while we were down is dead
            // the moment we are back.
            if let Some(expiry) = snapshot.grants.iter().find(|(s, _)| s == &slot) {
                self.grant_expiries.insert(slot, expiry.1);
            }
        }
        self.consumed_responses.extend(snapshot.consumed_responses);
    }

    /// Drop the session held for `(peer, device_id)`, reporting whether one
    /// was there.
    ///
    /// The counterpart to [`install_session`](Self::install_session), and what
    /// a caller reaches for when an owner revokes a device: without it a
    /// compromised device keeps receiving that peer's fan-out for as long as
    /// the manager lives. The routing index rows are dropped with it, so the
    /// device's sender keys stop resolving immediately.
    pub fn revoke_device(&mut self, peer: &str, device_id: &str) -> bool {
        let slot = (peer.to_owned(), device_id.to_owned());
        self.forget_in_index(&slot);
        self.grant_expiries.remove(&slot);
        let Some(record) = self.peers.get_mut(peer) else {
            return false;
        };
        let removed = record.devices.remove(device_id).is_some();
        if record.devices.is_empty() {
            self.peers.remove(peer);
        }
        removed
    }

    /// Drop every session held for `peer`, returning how many were dropped.
    ///
    /// For retiring a whole owner identity rather than one of its devices.
    pub fn revoke_peer(&mut self, peer: &str) -> usize {
        let Some(record) = self.peers.remove(peer) else {
            return 0;
        };
        for device_id in record.devices.keys() {
            let slot = (peer.to_owned(), device_id.clone());
            self.sender_index.retain(|_, v| v != &slot);
        }
        record.devices.len()
    }

    /// **Owner side.** Sign a revocation of `device` under our own identity,
    /// apply it locally, and return the event to publish.
    ///
    /// The manager's identity signs, so this is only meaningful for devices we
    /// authorized ourselves; revoking someone else's device is not something
    /// this key can say.
    ///
    /// # Errors
    /// [`Nip104Error::Signer`] if signing fails.
    pub fn revoke_own_device(
        &mut self,
        device: &str,
        revoked_at: i64,
    ) -> Result<nostro2::NostrNote> {
        let revocation = super::OwnerRevocation::issue(&self.identity, device, revoked_at)?;
        self.record_revocation(&revocation);
        Ok(revocation.event().clone())
    }

    /// Apply an owner-signed revocation received from the wire: drop the named
    /// device's session and remember the cutoff so a stale grant cannot
    /// re-establish it.
    ///
    /// This is the receiving half of the revocation transport. The event is
    /// verified here — kind, device tag, and the owner's signature — so a
    /// caller cannot apply an unauthenticated revocation by accident, and one
    /// device cannot revoke a sibling: the revocation's author *is* the owner
    /// it revokes for.
    ///
    /// Returns whether a live session was dropped. A revocation for a device we
    /// hold no session with is still recorded, since it must outrank a grant
    /// that has not arrived yet.
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if the event is not a valid revocation.
    pub fn apply_revocation(&mut self, event: &nostro2::NostrNote) -> Result<bool> {
        let revocation = super::OwnerRevocation::from_event(event)?;
        Ok(self.record_revocation(&revocation))
    }

    /// Record a already-verified [`super::OwnerRevocation`], dropping the
    /// session it names.
    ///
    /// Only ever moves a cutoff forward: a replayed older revocation must not
    /// walk the cutoff back and re-admit grants a newer one already killed.
    pub fn record_revocation(&mut self, revocation: &super::OwnerRevocation) -> bool {
        let slot = (
            revocation.owner().to_owned(),
            revocation.device().to_owned(),
        );
        let cutoff = self
            .revocations
            .get(&slot)
            .copied()
            .unwrap_or(i64::MIN)
            .max(revocation.revoked_at());
        self.revocations.insert(slot, cutoff);
        self.revoke_device(revocation.owner(), revocation.device())
    }

    /// Whether `grant` is dead under a revocation this manager has seen.
    ///
    /// A grant issued strictly after the newest cutoff survives — that is an
    /// owner re-authorizing a device it had revoked.
    #[must_use]
    pub fn is_revoked(&self, grant: &OwnerAttestation) -> bool {
        let slot = (grant.owner().to_owned(), grant.device().to_owned());
        self.revocations
            .get(&slot)
            .is_some_and(|cutoff| grant.event().created_at <= *cutoff)
    }

    /// The revocation cutoff recorded for `(owner, device)`, if any.
    #[must_use]
    pub fn revocation_cutoff(&self, owner: &str, device: &str) -> Option<i64> {
        self.revocations
            .get(&(owner.to_owned(), device.to_owned()))
            .copied()
    }

    /// Remove every `sender_index` row that currently points at `slot`.
    fn forget_in_index(&mut self, slot: &SessionKey) {
        self.sender_index.retain(|_, v| v != slot);
    }

    /// End the session at `slot` if the grant behind it has lapsed by `now`.
    ///
    /// Called from the clock-aware entry points before any ratchet work, so a
    /// lapsed session is indistinguishable from one we never held — the
    /// routing index rows go with it.
    fn expire_grant_if_lapsed(&mut self, slot: &SessionKey, now: i64) {
        if self
            .grant_expiries
            .get(slot)
            .is_some_and(|expiry| now >= *expiry)
        {
            self.grant_expiries.remove(slot);
            self.revoke_device(&slot.0, &slot.1);
        }
    }

    /// End every session whose grant has lapsed by `now`; returns the count.
    ///
    /// For callers that hold the clock only occasionally (a periodic tick,
    /// a user-facing list): the laziness of the per-use check is otherwise
    /// invisible, since a session that is never touched never goes away.
    pub fn recheck_grants_at(&mut self, now: i64) -> usize {
        let lapsed: Vec<SessionKey> = self
            .grant_expiries
            .iter()
            .filter(|(_, expiry)| now >= **expiry)
            .map(|(slot, _)| slot.clone())
            .collect();
        for slot in &lapsed {
            self.revoke_device(&slot.0, &slot.1);
        }
        lapsed.len()
    }

    /// Re-index `slot` from its session's current accepted-sender set, dropping
    /// any rows that previously pointed at it. Called after a receive advances
    /// the ratchet (new current/next keys, banked skipped keys).
    fn reindex(&mut self, slot: &SessionKey) {
        self.forget_in_index(slot);
        if let Some(session) = self.peers.get(&slot.0).and_then(|p| p.devices.get(&slot.1)) {
            for sender in session.accepted_senders() {
                self.sender_index.insert(sender, slot.clone());
            }
        }
    }

    /// **Invitee side.** Accept `invite`, install the resulting initiator
    /// session (keyed under the inviter), and return the signed
    /// invite-response event to publish back.
    ///
    /// `owner_pubkey` is our optional multi-device owner key.
    ///
    /// # Errors
    /// Propagates [`Invite::accept`] crypto/signing failures.
    pub fn accept_invite(
        &mut self,
        invite: &Invite,
        owner_pubkey: Option<&str>,
        created_at: i64,
    ) -> Result<nostro2::NostrNote> {
        let (session, response) = invite.accept::<K>(&self.identity, owner_pubkey, created_at)?;
        let device_id = invite
            .device_id
            .clone()
            .unwrap_or_else(|| invite.inviter.clone());
        self.install_session(&invite.inviter, &device_id, session);
        Ok(response)
    }

    /// **Inviter side.** Consume an invite-response `event`, install the mirror
    /// responder session, and return the peer we now have a session with.
    ///
    /// The handshake authenticates the invitee's *device*, not the owner key
    /// it claims, so the claim alone cannot decide where the session is filed.
    /// This method therefore always keys the session under the authenticated
    /// device identity. To group a peer's devices under one owner, use
    /// [`receive_invite_response_with_owner`](Self::receive_invite_response_with_owner)
    /// and supply the owner's signed [`OwnerAttestation`].
    ///
    /// # Errors
    /// Propagates [`Invite::receive`] failures (bad signature, wrong kind,
    /// missing ephemeral secret, crypto).
    pub fn receive_invite_response(
        &mut self,
        invite: &Invite,
        event: &nostro2::NostrNote,
    ) -> Result<String> {
        let response_id = Self::response_id(event)?;
        let (session, recovered) = invite.receive::<K>(event, &self.identity)?;
        let peer = recovered.invitee_identity.clone();
        self.claim_response(response_id)?;
        self.install_session(&peer, &recovered.invitee_identity, session);
        Ok(peer)
    }

    /// The canonical id identifying one handshake, which is what makes a
    /// response single-use. An unsigned or id-less event never reaches here
    /// through [`Invite::receive`], but the id is required rather than assumed.
    ///
    /// Returns the decoded [`nostro2::NostrEventId`] rather than the hex text,
    /// so two spellings of one response are one handshake.
    fn response_id(event: &nostro2::NostrNote) -> Result<nostro2::NostrEventId> {
        use nostro2::NostrEvent as _;
        event.event_id().ok_or_else(|| {
            Nip104Error::InvalidInvite(
                "invite response carries no usable event id".into(),
            )
        })
    }

    /// Record a handshake as consumed, refusing a replay.
    ///
    /// Called only after the response has been cryptographically accepted, so
    /// a forged event cannot burn an id that a genuine response would need.
    fn claim_response(&mut self, response_id: nostro2::NostrEventId) -> Result<()> {
        if !self.consumed_responses.insert(response_id) {
            return Err(Nip104Error::InvalidInvite(
                "invite response was already consumed".into(),
            ));
        }
        Ok(())
    }

    /// **Inviter side.** Like [`receive_invite_response`](Self::receive_invite_response),
    /// but files the session under the invitee's claimed owner key *after*
    /// proving that owner authorized the device.
    ///
    /// `attestation` must be the owner-signed grant naming the invitee's
    /// device (see [`OwnerAttestation::issue`]). The claimed owner, the grant's
    /// signer, and the grant's device must all agree, or the response is
    /// rejected outright rather than quietly downgraded — a caller that asked
    /// for owner grouping should hear that it did not happen.
    ///
    /// The manager's [`GrantPolicy`] still applies: an unbounded grant, or one
    /// running longer than the policy honours, is refused here even without a
    /// clock, because both are properties of the signed event rather than of
    /// the current time. Only *has it lapsed yet* is skipped, so prefer
    /// [`receive_invite_response_with_owner_at`](Self::receive_invite_response_with_owner_at)
    /// wherever the time is known.
    ///
    /// # Errors
    /// Propagates [`Invite::receive`] failures, and returns
    /// [`Nip104Error::InvalidInvite`] if the response claims no owner, the
    /// attestation does not bind that owner to the authenticated device, the
    /// grant was revoked, or it fails this manager's [`GrantPolicy`].
    pub fn receive_invite_response_with_owner(
        &mut self,
        invite: &Invite,
        event: &nostro2::NostrNote,
        attestation: &nostro2::NostrNote,
    ) -> Result<String> {
        self.receive_owner_response(invite, event, attestation, None)
    }

    /// **Inviter side.** As
    /// [`receive_invite_response_with_owner`](Self::receive_invite_response_with_owner),
    /// but also refuses an attestation that has expired by `now` (unix
    /// seconds).
    ///
    /// This is the form to prefer: a device authorized indefinitely stays
    /// authorized after it is lost, and only a bounded grant limits that.
    ///
    /// # Errors
    /// As [`receive_invite_response_with_owner`](Self::receive_invite_response_with_owner),
    /// plus [`Nip104Error::InvalidInvite`] if the grant has already lapsed.
    pub fn receive_invite_response_with_owner_at(
        &mut self,
        invite: &Invite,
        event: &nostro2::NostrNote,
        attestation: &nostro2::NostrNote,
        now: i64,
    ) -> Result<String> {
        self.receive_owner_response(invite, event, attestation, Some(now))
    }

    /// Shared body of the two owner-grouping entry points. `now` is `None`
    /// when the caller has no clock, which skips only the expiry check.
    fn receive_owner_response(
        &mut self,
        invite: &Invite,
        event: &nostro2::NostrNote,
        attestation: &nostro2::NostrNote,
        now: Option<i64>,
    ) -> Result<String> {
        let response_id = Self::response_id(event)?;
        let (session, recovered) = invite.receive::<K>(event, &self.identity)?;
        let claimed_owner = recovered.owner_public_key.clone().ok_or_else(|| {
            Nip104Error::InvalidInvite("response claims no owner to attest".into())
        })?;
        // Binds the grant's signer, the claimed owner, and the authenticated
        // device in one check; a grant for another device, or signed by anyone
        // but the claimed owner, fails here.
        let grant = match now {
            Some(now) => OwnerAttestation::verify_at(
                attestation,
                &claimed_owner,
                &recovered.invitee_identity,
                now,
            )?,
            None => {
                OwnerAttestation::verify_without_expiry(
                    attestation,
                    &claimed_owner,
                    &recovered.invitee_identity,
                )?
            }
        };
        // A signature proves the owner said it, not that we accept the terms.
        // Every knob on a grant is set by the party it benefits, so an owner
        // may issue itself an unbounded one; whether that is good enough is
        // this consumer's call, not the issuer's.
        match now {
            Some(now) => self.grant_policy.check(&grant, now)?,
            None => self.grant_policy.check_without_clock(&grant)?,
        }
        // A valid signature is not enough: the device may hold a grant the
        // owner has since withdrawn. Without this the transport would be
        // decorative, since the revoked device could simply hand its old grant
        // to the next handshake and be re-filed under the owner.
        if self.is_revoked(&grant) {
            return Err(Nip104Error::InvalidInvite(
                "owner attestation was revoked by its owner".into(),
            ));
        }
        self.claim_response(response_id)?;
        self.install_session(&claimed_owner, &recovered.invitee_identity, session);
        // The session inherits the grant's lifetime: once the grant lapses, the
        // clock-aware entry points close it. install_session cleared any
        // superseded row, so a re-handshake under a fresh grant replaces it.
        if let Some(expires_at) = grant.expires_at() {
            self.grant_expiries.insert(
                (claimed_owner.clone(), recovered.invitee_identity.clone()),
                expires_at,
            );
        }
        Ok(claimed_owner)
    }

    /// Route an inbound kind-[`MESSAGE_EVENT_KIND`] event to the session that
    /// accepts its sender, commit that session's ratchet advance, and return
    /// the decrypted message.
    ///
    /// The clock-free form: a session opened under an owner grant stays usable
    /// here even after that grant lapses — only revocation ends it. Prefer
    /// [`Self::process_event_at`], which drops the session the moment its
    /// grant has lapsed.
    ///
    /// Routing is O(log n) via the [`sender_index`](SessionManager): the
    /// event's `pubkey` (the sender's current DH key) is looked up directly,
    /// so a foreign or forged event misses without touching any ratchet.
    /// Returns `None` if the event is not a message event, names a sender we
    /// don't hold, or fails to decrypt (replay/tamper — the codec verifies the
    /// signature).
    pub fn process_event(&mut self, event: &nostro2::NostrNote) -> Option<ReceivedMessage> {
        self.process_event_inner(event, None)
    }

    /// Route an inbound message at time `now`, as
    /// [`Self::process_event`], but first enforce the owner grant behind the
    /// session it routes to: a grant that has lapsed by `now` drops the
    /// session (routing index included) and the event is ignored.
    ///
    /// This is the form to prefer: without it, a session opened under a
    /// bounded grant keeps accepting messages for as long as the process
    /// lives, whatever the grant said.
    pub fn process_event_at(
        &mut self,
        event: &nostro2::NostrNote,
        now: i64,
    ) -> Option<ReceivedMessage> {
        self.process_event_inner(event, Some(now))
    }

    fn process_event_inner(
        &mut self,
        event: &nostro2::NostrNote,
        now: Option<i64>,
    ) -> Option<ReceivedMessage> {
        if event.kind != MESSAGE_EVENT_KIND {
            return None;
        }
        // Exact O(log n) route: the sender DH key indexes at most one session.
        let slot = self.sender_index.get(&event.pubkey)?.clone();
        if let Some(now) = now {
            self.expire_grant_if_lapsed(&slot, now);
        }
        let session = self.peers.get_mut(&slot.0)?.devices.get_mut(&slot.1)?;
        let (next, plaintext) = session.plan_receive_event(event).ok()?;
        session.apply(next);
        // The receive may have turned the ratchet or banked skipped keys, so the
        // accepted-sender set changed: refresh this slot's index rows.
        self.reindex(&slot);
        Some(ReceivedMessage {
            peer: slot.0,
            device_id: slot.1,
            plaintext,
        })
    }

    /// Fan out: encrypt `payload` to **every** device session held for `peer`,
    /// committing each ratchet advance, and return one signed kind-1060 event
    /// per device ready to publish.
    ///
    /// Devices that cannot send yet (their first inbound message hasn't
    /// arrived) are skipped. The returned order follows sorted device id.
    ///
    /// All devices are planned before any is committed, so a failure on the
    /// third device does not leave the first two advanced with their events
    /// discarded. Either every session moves and the caller gets every event,
    /// or nothing moves at all.
    ///
    /// # Errors
    /// [`Nip104Error::UnknownPeer`] if we hold no sessions for `peer`; plus any
    /// per-session send failure, in which case no session has advanced.
    pub fn send(
        &mut self,
        peer: &str,
        payload: &[u8],
        created_at: i64,
    ) -> Result<Vec<nostro2::NostrNote>> {
        self.send_inner(peer, payload, created_at, None)
    }

    /// Fan out at time `now`, as [`Self::send`], dropping every device whose
    /// owner grant has lapsed by `now` before anything is encrypted.
    ///
    /// This is the form to prefer, for the same reason as
    /// [`Self::process_event_at`].
    ///
    /// # Errors
    /// As [`Self::send`].
    pub fn send_at(
        &mut self,
        peer: &str,
        payload: &[u8],
        created_at: i64,
        now: i64,
    ) -> Result<Vec<nostro2::NostrNote>> {
        self.send_inner(peer, payload, created_at, Some(now))
    }

    fn send_inner(
        &mut self,
        peer: &str,
        payload: &[u8],
        created_at: i64,
        now: Option<i64>,
    ) -> Result<Vec<nostro2::NostrNote>> {
        if let Some(now) = now {
            for device_id in self.devices(peer) {
                self.expire_grant_if_lapsed(&(peer.to_owned(), device_id), now);
            }
        }
        let record = self
            .peers
            .get_mut(peer)
            .filter(|p| !p.devices.is_empty())
            .ok_or_else(|| Nip104Error::UnknownPeer(peer.to_owned()))?;

        let mut planned = Vec::with_capacity(record.devices.len());
        for (device_id, session) in &record.devices {
            if !session.can_send() {
                continue;
            }
            let (next, event) = session.plan_send_event(payload, created_at)?;
            planned.push((device_id.clone(), next, event));
        }

        let mut events = Vec::with_capacity(planned.len());
        for (device_id, next, event) in planned {
            if let Some(session) = record.devices.get_mut(&device_id) {
                session.apply(next);
                events.push(event);
            }
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Concrete-typed `public_key()` calls need the trait in scope; library code
    // reaches it through the `NostrKeypair: NostrSigner` bound.
    use nostro2_traits::NostrSigner as _;

    type K = crate::tests::NipTester;

    fn ident(seed: u8) -> K {
        K::from_secret_bytes(&[seed; 32]).unwrap()
    }

    const NOW: i64 = 1_700_000_000;

    /// A week — comfortably inside [`super::DEFAULT_MAX_LIFETIME`], so these
    /// tests exercise the strict default rather than working around it.
    const GRANT_TTL: i64 = 7 * 24 * 60 * 60;

    /// A grant of the shape the default policy expects: bounded, and short.
    fn grant(owner: &K, device: &str, created_at: i64) -> OwnerAttestation {
        OwnerAttestation::issue_until(owner, device, created_at, Some(created_at + GRANT_TTL))
            .unwrap()
    }

    /// Two managers bootstrap via an invite, then chat *through the manager* —
    /// routing and fan-out both exercised end to end.
    #[test]
    fn two_managers_handshake_and_chat() {
        let mut alice = SessionManager::new(ident(0x01));
        let mut bob = SessionManager::new(ident(0x02));

        // Alice mints an invite and keeps it (holds the ephemeral secret).
        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();

        // Bob accepts → his manager installs an initiator session with Alice,
        // and emits a response Alice must consume.
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        assert!(bob.has_session(alice.our_pubkey()));

        let peer = alice.receive_invite_response(&invite, &response).unwrap();
        assert_eq!(peer, bob.our_pubkey());
        assert!(alice.has_session(bob.our_pubkey()));

        // Bob (initiator) speaks first; Alice routes it home.
        let outbound = bob.send(alice.our_pubkey(), b"hello alice", NOW).unwrap();
        assert_eq!(outbound.len(), 1);
        let got = alice.process_event(&outbound[0]).expect("alice decrypts");
        assert_eq!(got.peer, bob.our_pubkey());
        assert_eq!(got.plaintext, b"hello alice");

        // And the reply direction.
        let reply = alice.send(bob.our_pubkey(), b"hi bob", NOW).unwrap();
        assert_eq!(reply.len(), 1);
        let got = bob.process_event(&reply[0]).expect("bob decrypts");
        assert_eq!(got.peer, alice.our_pubkey());
        assert_eq!(got.plaintext, b"hi bob");
    }

    /// One peer, two devices, one owner: a single `send` fans out to both, and
    /// each device's manager decrypts exactly its own copy. Grouping the two
    /// devices under the owner requires the owner's signed grant for each.
    #[test]
    fn send_fans_out_to_every_device() {
        let mut alice = SessionManager::new(ident(0x10));

        // Bob runs two devices under one owner key.
        let bob_owner_key = ident(0x20);
        let bob_owner = bob_owner_key.public_key();
        let dev1_identity = ident(0x21);
        let dev2_identity = ident(0x22);
        let dev1_pubkey = dev1_identity.public_key();
        let dev2_pubkey = dev2_identity.public_key();
        let mut bob_dev1 = SessionManager::new(dev1_identity);
        let mut bob_dev2 = SessionManager::new(dev2_identity);

        // The owner vouches for each device it actually runs.
        let grant1 = grant(&bob_owner_key, &dev1_pubkey, NOW);
        let grant2 = grant(&bob_owner_key, &dev2_pubkey, NOW);

        // One public invite; both devices accept it, each claiming the owner.
        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let r1 = bob_dev1
            .accept_invite(&invite, Some(&bob_owner), NOW)
            .unwrap();
        let r2 = bob_dev2
            .accept_invite(&invite, Some(&bob_owner), NOW)
            .unwrap();

        // Alice receives both → one peer (the owner) with two device sessions.
        let p1 = alice
            .receive_invite_response_with_owner(&invite, &r1, grant1.event())
            .unwrap();
        let p2 = alice
            .receive_invite_response_with_owner(&invite, &r2, grant2.event())
            .unwrap();
        assert_eq!(p1, bob_owner);
        assert_eq!(p2, bob_owner);
        assert_eq!(alice.devices(&bob_owner).len(), 2);

        // Initiator devices must speak first to open their send chains.
        let m1 = bob_dev1.send(alice.our_pubkey(), b"d1 up", NOW).unwrap();
        let m2 = bob_dev2.send(alice.our_pubkey(), b"d2 up", NOW).unwrap();
        assert_eq!(alice.process_event(&m1[0]).unwrap().plaintext, b"d1 up");
        assert_eq!(alice.process_event(&m2[0]).unwrap().plaintext, b"d2 up");

        // One send → two events, one per device.
        let fanned = alice.send(&bob_owner, b"broadcast", NOW).unwrap();
        assert_eq!(fanned.len(), 2);

        // Each device decrypts exactly one of the two; neither takes both.
        let to_dev1 = fanned
            .iter()
            .filter_map(|e| bob_dev1.process_event(e))
            .collect::<Vec<_>>();
        let to_dev2 = fanned
            .iter()
            .filter_map(|e| bob_dev2.process_event(e))
            .collect::<Vec<_>>();
        assert_eq!(to_dev1.len(), 1);
        assert_eq!(to_dev2.len(), 1);
        assert_eq!(to_dev1[0].plaintext, b"broadcast");
        assert_eq!(to_dev2[0].plaintext, b"broadcast");
    }

    /// Snapshot every session out of one manager, rebuild a fresh manager by
    /// replaying them through `install_session`, and confirm the restored
    /// manager decrypts and continues the conversation.
    #[test]
    fn sessions_snapshot_round_trip() {
        let mut alice = SessionManager::new(ident(0x51));
        let mut bob = SessionManager::new(ident(0x52));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &response).unwrap();

        // Bob (initiator) opens his chain; Alice receives.
        let up = bob.send(alice.our_pubkey(), b"hello", NOW).unwrap();
        assert_eq!(alice.process_event(&up[0]).unwrap().plaintext, b"hello");

        // Snapshot Alice's sessions and rebuild a fresh manager from them.
        let snaps: Vec<((String, String), super::super::SessionState)> = alice
            .sessions()
            .map(|((p, d), st)| ((p.to_owned(), d.to_owned()), st.clone()))
            .collect();
        assert_eq!(snaps.len(), 1);
        let mut alice2 = SessionManager::new(ident(0x51));
        for ((peer, device), state) in snaps {
            alice2.install_session(&peer, &device, Session::from_state(state));
        }

        // The revived manager continues the conversation in both directions.
        let up2 = bob.send(alice.our_pubkey(), b"again", NOW).unwrap();
        assert_eq!(alice2.process_event(&up2[0]).unwrap().plaintext, b"again");
        let reply = alice2.send(bob.our_pubkey(), b"hi back", NOW).unwrap();
        assert_eq!(bob.process_event(&reply[0]).unwrap().plaintext, b"hi back");
    }

    /// Ratchet state and handshake history must be persisted together. A
    /// restore that carries only the sessions forgets which responses are
    /// spent, and replaying one rebuilds the initial responder state over the
    /// restored chain — rolling it back and reopening the replay window.
    #[test]
    fn a_restored_manager_still_refuses_a_consumed_invite_response() {
        let mut alice = SessionManager::new(ident(0x71));
        let mut bob = SessionManager::new(ident(0x72));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &response).unwrap();

        let first = bob.send(alice.our_pubkey(), b"first", NOW).unwrap();
        assert_eq!(alice.process_event(&first[0]).unwrap().plaintext, b"first");

        let snapshot = alice.snapshot();
        assert_eq!(snapshot.session_count(), 1);
        assert_eq!(snapshot.consumed_count(), 1);
        assert!(!snapshot.is_empty());

        let mut revived = SessionManager::new(ident(0x71));
        revived.restore(snapshot);
        assert_eq!(revived.session_count(), 1);

        let err = revived
            .receive_invite_response(&invite, &response)
            .unwrap_err();
        assert!(
            matches!(err, Nip104Error::InvalidInvite(_)),
            "a restored manager accepted a spent handshake, got {err:?}"
        );

        // The restored chain kept its position rather than being rolled back.
        let second = bob.send(alice.our_pubkey(), b"second", NOW).unwrap();
        assert_eq!(
            revived.process_event(&second[0]).unwrap().plaintext,
            b"second"
        );
        assert!(
            revived.process_event(&first[0]).is_none(),
            "the restored session reopened the window on a consumed message"
        );
    }

    /// Restoring merges handshake history rather than replacing it: a response
    /// consumed by the live manager stays consumed even when the snapshot
    /// predates it, so a restore cannot widen what a replay can reach.
    #[test]
    fn restoring_an_older_snapshot_does_not_forget_a_newer_handshake() {
        let mut alice = SessionManager::new(ident(0x73));
        let mut bob = SessionManager::new(ident(0x74));

        let empty = alice.snapshot();
        assert!(empty.is_empty());

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &response).unwrap();

        alice.restore(empty);

        let err = alice
            .receive_invite_response(&invite, &response)
            .unwrap_err();
        assert!(
            matches!(err, Nip104Error::InvalidInvite(_)),
            "an older snapshot erased a newer consumed handshake, got {err:?}"
        );
    }

    /// Revoking a device must actually stop its traffic. Removing the session
    /// without dropping its routing index rows would leave the device's sender
    /// keys resolving to a slot that no longer exists.
    #[test]
    fn a_revoked_device_stops_being_routed() {
        let mut alice = SessionManager::new(ident(0x81));
        let mut bob = SessionManager::new(ident(0x82));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &response).unwrap();

        let before = bob.send(alice.our_pubkey(), b"before", NOW).unwrap();
        assert_eq!(alice.process_event(&before[0]).unwrap().plaintext, b"before");
        assert_eq!(alice.session_count(), 1);

        assert!(alice.routing_index_len() > 0);

        let device = bob.our_pubkey().to_owned();
        assert!(alice.revoke_device(bob.our_pubkey(), &device));
        assert_eq!(alice.session_count(), 0);
        assert!(!alice.has_session(bob.our_pubkey()));

        // The index is emptied with the session. Routing re-checks that the
        // session exists, so a leftover row would not misdeliver — but it
        // would accumulate under a key the peer chooses.
        assert_eq!(
            alice.routing_index_len(),
            0,
            "revocation left routing rows pointing at a dropped session"
        );

        // Traffic from the revoked device no longer routes anywhere.
        let after = bob.send(alice.our_pubkey(), b"after", NOW).unwrap();
        assert!(
            alice.process_event(&after[0]).is_none(),
            "a revoked device was still routed"
        );

        // Revoking twice is not an error, it just reports nothing was there.
        assert!(!alice.revoke_device(bob.our_pubkey(), &device));
    }

    /// Revoking a whole owner drops every device filed under it.
    #[test]
    fn revoking_a_peer_drops_all_of_its_devices() {
        let mut alice = SessionManager::new(ident(0x83));
        let owner_key = ident(0x84);
        let owner = owner_key.public_key();

        let mut devices = Vec::new();
        for seed in [0x85_u8, 0x86, 0x87] {
            let mut device = SessionManager::new(ident(seed));
            let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
            let response = device.accept_invite(&invite, Some(&owner), NOW).unwrap();
            let grant = grant(&owner_key, device.our_pubkey(), NOW);
            alice
                .receive_invite_response_with_owner(&invite, &response, grant.event())
                .unwrap();
            devices.push(device);
        }
        assert_eq!(alice.session_count(), 3);

        assert_eq!(alice.revoke_peer(&owner), 3);
        assert_eq!(alice.session_count(), 0);
        assert!(!alice.has_session(&owner));
        assert_eq!(
            alice.routing_index_len(),
            0,
            "revoking an owner left routing rows behind"
        );

        for device in &mut devices {
            let event = device.send(alice.our_pubkey(), b"after", NOW).unwrap();
            assert!(
                alice.process_event(&event[0]).is_none(),
                "a device of a revoked owner was still routed"
            );
        }

        assert_eq!(alice.revoke_peer(&owner), 0);
    }

    /// An expired grant must not buy a device a session, and the expiry-aware
    /// entry point is what enforces that.
    #[test]
    fn an_expired_grant_does_not_open_a_session() {
        let mut alice = SessionManager::new(ident(0x88));
        let mut bob = SessionManager::new(ident(0x89));
        let owner_key = ident(0x8a);
        let owner = owner_key.public_key();
        let expiry = NOW + 3600;

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();
        let grant =
            OwnerAttestation::issue_until(&owner_key, bob.our_pubkey(), NOW, Some(expiry))
                .unwrap();

        let err = alice
            .receive_invite_response_with_owner_at(
                &invite,
                &response,
                grant.event(),
                expiry + 1,
            )
            .unwrap_err();
        assert!(
            matches!(err, Nip104Error::InvalidInvite(_)),
            "an expired grant opened a session, got {err:?}"
        );
        assert_eq!(alice.session_count(), 0);

        // The same grant, inside its window, is accepted. The handshake was
        // not consumed by the rejected attempt.
        alice
            .receive_invite_response_with_owner_at(
                &invite,
                &response,
                grant.event(),
                expiry - 1,
            )
            .unwrap();
        assert_eq!(alice.session_count(), 1);
    }

    /// A manager owns the long-term identity key and every live ratchet, so
    /// it is the single most dangerous object to log. Neither its identity
    /// secret nor decrypted plaintext may survive a Debug render.
    #[test]
    fn debug_never_renders_manager_secrets() {
        let alice_identity = ident(0x61);
        let identity_secret = alice_identity.secret_key();
        let mut alice = SessionManager::new(alice_identity);
        let mut bob = SessionManager::new(ident(0x62));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &response).unwrap();

        let outbound = bob.send(alice.our_pubkey(), b"private message body", NOW).unwrap();
        let received = alice.process_event(&outbound[0]).expect("alice decrypts");

        let rendered = format!("{alice:?}{received:?}");
        assert!(
            !rendered.contains(identity_secret.as_str()),
            "Debug leaked the identity secret: {rendered}"
        );
        assert!(
            !rendered.contains("private message body"),
            "Debug leaked plaintext: {rendered}"
        );
        assert!(rendered.contains("<redacted>"), "got {rendered}");
        // Routing data stays legible so the render is still worth printing.
        assert!(rendered.contains(bob.our_pubkey()));
    }

    /// A device that simply *claims* an owner key must not be filed under it.
    /// Otherwise anyone who can get an invite response processed lands in the
    /// victim owner's device set, and the next `send` to that owner encrypts
    /// to the attacker as well.
    #[test]
    fn an_unauthorized_owner_claim_does_not_bind_the_device() {
        let mut alice = SessionManager::new(ident(0x81));
        let victim_owner = ident(0x82).public_key();
        let attacker = ident(0x83);
        let mut attacker_mgr = SessionManager::new(attacker);

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        // The attacker asserts the victim's owner key with nothing to back it.
        let response = attacker_mgr
            .accept_invite(&invite, Some(&victim_owner), NOW)
            .unwrap();

        let peer = alice.receive_invite_response(&invite, &response).unwrap();

        assert_ne!(
            peer,
            victim_owner,
            "an unauthenticated owner claim must not name the peer"
        );
        assert!(
            !alice.has_session(&victim_owner),
            "attacker was installed under the victim owner key"
        );
    }

    /// The attacker's end goal: being included in the victim owner's fan-out.
    /// Even with a genuine session of its own, an unattested device must never
    /// receive a copy of mail addressed to the owner it merely claimed.
    #[test]
    fn an_unattested_device_is_excluded_from_owner_fan_out() {
        let mut alice = SessionManager::new(ident(0x91));
        let owner_key = ident(0x92);
        let owner = owner_key.public_key();

        // A device the owner really runs, with a signed grant.
        let honest_identity = ident(0x93);
        let honest_pubkey = honest_identity.public_key();
        let grant = grant(&owner_key, &honest_pubkey, NOW);
        let mut honest = SessionManager::new(honest_identity);

        // An attacker claiming the same owner, with no grant at all.
        let mut attacker = SessionManager::new(ident(0x94));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let honest_response = honest.accept_invite(&invite, Some(&owner), NOW).unwrap();
        let attacker_response = attacker.accept_invite(&invite, Some(&owner), NOW).unwrap();

        alice
            .receive_invite_response_with_owner(&invite, &honest_response, grant.event())
            .unwrap();
        // Without a grant the attacker is filed under its own device key.
        let attacker_peer = alice
            .receive_invite_response(&invite, &attacker_response)
            .unwrap();
        assert_ne!(attacker_peer, owner);

        // Both open their send chains so both *could* receive a fan-out.
        let up = honest.send(alice.our_pubkey(), b"up", NOW).unwrap();
        alice.process_event(&up[0]).unwrap();
        let up = attacker.send(alice.our_pubkey(), b"up", NOW).unwrap();
        alice.process_event(&up[0]).unwrap();

        // One send to the owner reaches the attested device only.
        let fanned = alice.send(&owner, b"owner mail", NOW).unwrap();
        assert_eq!(alice.devices(&owner).len(), 1);
        assert_eq!(fanned.len(), 1);

        let attacker_hits: Vec<_> = fanned
            .iter()
            .filter_map(|e| attacker.process_event(e))
            .collect();
        assert!(
            attacker_hits.is_empty(),
            "unattested device received the owner's mail"
        );
        let honest_hits: Vec<_> = fanned
            .iter()
            .filter_map(|e| honest.process_event(e))
            .collect();
        assert_eq!(honest_hits.len(), 1);
        assert_eq!(honest_hits[0].plaintext, b"owner mail");
    }

    /// The property the whole transport exists for. Dropping the session is
    /// not revocation: the revoked device still holds its signed grant, and a
    /// grant is all a handshake asks for. Without the remembered cutoff the
    /// device walks straight back in on the next invite.
    #[test]
    fn a_revoked_grant_cannot_re_establish_a_session() {
        let mut alice = SessionManager::new(ident(0xd1));
        let owner_key = ident(0xd2);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xd3));

        let grant = grant(&owner_key, bob.our_pubkey(), NOW);

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();
        alice
            .receive_invite_response_with_owner(&invite, &response, grant.event())
            .unwrap();
        assert!(alice.has_session(&owner));

        // The owner revokes the device and publishes the statement.
        let revocation =
            super::super::OwnerRevocation::issue(&owner_key, bob.our_pubkey(), NOW + 10).unwrap();
        assert!(
            alice.apply_revocation(revocation.event()).unwrap(),
            "applying the revocation should have dropped the live session"
        );
        assert!(!alice.has_session(&owner));

        // The revoked device retries with the very same still-valid grant.
        let invite2 = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let mut bob_again = SessionManager::new(ident(0xd3));
        let response2 = bob_again.accept_invite(&invite2, Some(&owner), NOW).unwrap();
        let result =
            alice.receive_invite_response_with_owner(&invite2, &response2, grant.event());

        assert!(
            matches!(result, Err(Nip104Error::InvalidInvite(_))),
            "a revoked grant re-opened a session: {result:?}"
        );
        assert!(!alice.has_session(&owner));
    }

    /// A revocation must not be a life sentence: an owner that recovers a
    /// device has to be able to re-authorize it, and only a grant issued
    /// strictly after the cutoff should do that.
    #[test]
    fn an_owner_can_reauthorize_a_device_after_revoking_it() {
        let mut alice = SessionManager::new(ident(0xd4));
        let owner_key = ident(0xd5);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xd6));

        let revocation =
            super::super::OwnerRevocation::issue(&owner_key, bob.our_pubkey(), NOW).unwrap();
        alice.apply_revocation(revocation.event()).unwrap();
        assert_eq!(alice.revocation_cutoff(&owner, bob.our_pubkey()), Some(NOW));

        let stale = grant(&owner_key, bob.our_pubkey(), NOW - 60);
        assert!(alice.is_revoked(&stale));

        let fresh = grant(&owner_key, bob.our_pubkey(), NOW + 60);
        assert!(!alice.is_revoked(&fresh));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();
        alice
            .receive_invite_response_with_owner(&invite, &response, fresh.event())
            .expect("a grant issued after the cutoff must be honoured");
        assert!(alice.has_session(&owner));
    }

    /// A compromised device holds a valid grant and its own signing key. It
    /// must not be able to cancel its own revocation, nor revoke a sibling.
    #[test]
    fn a_device_cannot_revoke_for_its_owner() {
        let mut alice = SessionManager::new(ident(0xd7));
        let owner_key = ident(0xd8);
        let owner = owner_key.public_key();
        let attacker = ident(0xd9);
        let sibling = ident(0xda).public_key();

        // The attacker signs a revocation of its sibling with its own key.
        let forged = super::super::OwnerRevocation::issue(&attacker, &sibling, NOW).unwrap();
        // It verifies as a statement by the attacker about the sibling, so it
        // is applied - but under the attacker's own key, not the owner's.
        alice.apply_revocation(forged.event()).unwrap();

        assert_eq!(
            alice.revocation_cutoff(&owner, &sibling),
            None,
            "a device revoked a sibling on its owner's behalf"
        );

        let sibling_grant = grant(&owner_key, &sibling, NOW - 60);
        assert!(
            !alice.is_revoked(&sibling_grant),
            "a forged revocation killed a real grant"
        );
    }

    /// A revocation the manager forgets across a restart is a revocation a
    /// stale grant outlives. It must survive the snapshot, and restoring a
    /// snapshot taken *before* the revocation must not resurrect the session.
    #[test]
    fn a_revocation_survives_a_snapshot_round_trip() {
        let mut alice = SessionManager::new(ident(0xdb));
        let owner_key = ident(0xdc);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xdd));

        let grant = grant(&owner_key, bob.our_pubkey(), NOW);
        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();
        alice
            .receive_invite_response_with_owner(&invite, &response, grant.event())
            .unwrap();

        // Snapshot taken while the session is live, i.e. before the revocation.
        let before = alice.snapshot();
        assert_eq!(before.revocation_count(), 0);

        let revocation =
            super::super::OwnerRevocation::issue(&owner_key, bob.our_pubkey(), NOW + 10).unwrap();
        alice.apply_revocation(revocation.event()).unwrap();

        let after = alice.snapshot();
        assert_eq!(after.revocation_count(), 1);

        // A fresh manager restored from the post-revocation snapshot still
        // refuses the stale grant.
        let mut restored = SessionManager::new(ident(0xdb));
        restored.restore(after);
        assert!(restored.is_revoked(&grant));
        assert!(!restored.has_session(&owner));

        // Restoring the *older* snapshot must not resurrect the revoked
        // session, nor walk the cutoff back.
        restored.restore(before);
        assert!(
            !restored.has_session(&owner),
            "an older snapshot resurrected a revoked session"
        );
        assert_eq!(
            restored.revocation_cutoff(&owner, bob.our_pubkey()),
            Some(NOW + 10)
        );
    }

    /// A replayed older revocation must not walk the cutoff back and re-admit
    /// grants a newer one already killed.
    #[test]
    fn a_replayed_older_revocation_does_not_walk_the_cutoff_back() {
        let mut alice = SessionManager::new(ident(0xde));
        let owner_key = ident(0xdf);
        let owner = owner_key.public_key();
        let device = ident(0xe0).public_key();

        let old = super::super::OwnerRevocation::issue(&owner_key, &device, NOW).unwrap();
        let new =
            super::super::OwnerRevocation::issue(&owner_key, &device, NOW + 3600).unwrap();

        alice.apply_revocation(new.event()).unwrap();
        alice.apply_revocation(old.event()).unwrap();

        assert_eq!(
            alice.revocation_cutoff(&owner, &device),
            Some(NOW + 3600),
            "a replayed older revocation moved the cutoff back"
        );

        let between = grant(&owner_key, &device, NOW + 60);
        assert!(
            alice.is_revoked(&between),
            "a grant the newer revocation killed was re-admitted"
        );
    }

    /// The owner-side helper signs under our own identity and applies locally,
    /// so the caller has one event to publish and no second step to forget.
    #[test]
    fn revoking_our_own_device_yields_a_publishable_event() {
        let mut owner = SessionManager::new(ident(0xe1));
        let device = ident(0xe2).public_key();

        let event = owner.revoke_own_device(&device, NOW).unwrap();

        let parsed = super::super::OwnerRevocation::from_event(&event).unwrap();
        assert_eq!(parsed.owner(), owner.our_pubkey());
        assert_eq!(parsed.device(), device);
        assert_eq!(
            owner.revocation_cutoff(owner.our_pubkey(), &device),
            Some(NOW)
        );

        // A peer applying the published event reaches the same conclusion.
        let mut peer = SessionManager::new(ident(0xe3));
        peer.apply_revocation(&event).unwrap();
        assert_eq!(peer.revocation_cutoff(parsed.owner(), &device), Some(NOW));
    }

    /// The policy has to be wired into the handshake, not merely stored. A
    /// fresh manager refuses an unbounded grant without being configured to.
    #[test]
    fn a_new_manager_refuses_an_unbounded_grant_by_default() {
        let mut alice = SessionManager::new(ident(0xf1));
        let owner_key = ident(0xf2);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xf3));

        assert!(alice.grant_policy().requires_expiry());

        let forever = OwnerAttestation::issue(&owner_key, bob.our_pubkey(), NOW).unwrap();
        assert_eq!(forever.expires_at(), None);

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();
        let result =
            alice.receive_invite_response_with_owner(&invite, &response, forever.event());

        assert!(
            matches!(result, Err(Nip104Error::InvalidInvite(_))),
            "an unbounded grant opened a session under the default policy: {result:?}"
        );
        assert!(!alice.has_session(&owner));
    }

    /// Loosening the policy is a decision the caller states out loud, and it
    /// takes effect on the same manager that refused the grant a moment ago.
    #[test]
    fn the_permissive_policy_restores_the_old_behaviour() {
        let mut alice = SessionManager::new(ident(0xf4));
        let owner_key = ident(0xf5);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xf6));

        let forever = OwnerAttestation::issue(&owner_key, bob.our_pubkey(), NOW).unwrap();
        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();

        alice.set_grant_policy(GrantPolicy::permissive());
        assert!(!alice.grant_policy().requires_expiry());

        alice
            .receive_invite_response_with_owner(&invite, &response, forever.event())
            .expect("the permissive policy accepts what the default refused");
        assert!(alice.has_session(&owner));
    }

    /// The clockless entry point cannot ask whether a grant has lapsed, but it
    /// can still ask whether the grant was bounded at all - and that is the
    /// question that decides whether a lost device stays authorized forever.
    #[test]
    fn the_clockless_path_still_refuses_an_unbounded_grant() {
        let mut alice = SessionManager::new(ident(0xf7));
        let owner_key = ident(0xf8);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xf9));

        let forever = OwnerAttestation::issue(&owner_key, bob.our_pubkey(), NOW).unwrap();
        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();

        // No clock is supplied, and it is still refused.
        assert!(
            alice
                .receive_invite_response_with_owner(&invite, &response, forever.event())
                .is_err()
        );

        // A bounded grant passes the same clockless path.
        let invite2 = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let mut bob2 = SessionManager::new(ident(0xf9));
        let response2 = bob2.accept_invite(&invite2, Some(&owner), NOW).unwrap();
        let bounded = grant(&owner_key, bob2.our_pubkey(), NOW);
        alice
            .receive_invite_response_with_owner(&invite2, &response2, bounded.event())
            .unwrap();
        assert!(alice.has_session(&owner));
    }

    /// The grant a session was opened under must outlive the session itself:
    /// once it lapses, the clock-aware receive drops the session rather than
    /// routing another message into it.
    #[test]
    fn a_lapsed_grant_closes_the_session_it_opened() {
        let mut alice = SessionManager::new(ident(0xd1));
        let owner_key = ident(0xd2);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xd3));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();
        let grant =
            OwnerAttestation::issue_until(&owner_key, bob.our_pubkey(), NOW, Some(NOW + 100))
                .unwrap();
        alice
            .receive_invite_response_with_owner_at(&invite, &response, grant.event(), NOW)
            .unwrap();
        assert!(alice.has_session(&owner));

        // The initiator speaks first; inside the grant's life, traffic flows
        // both ways.
        let inbound = bob.send(alice.our_pubkey(), b"inside", NOW + 50).unwrap();
        assert!(alice.process_event_at(&inbound[0], NOW + 50).is_some());
        let out = alice.send(&owner, b"reply", NOW + 60).unwrap();
        assert!(bob.process_event(&out[0]).is_some());

        // One second past expiry, the same peer's message is refused and the
        // session it would have routed to is gone — routing index included.
        let late = bob.send(alice.our_pubkey(), b"after", NOW + 101).unwrap();
        assert!(alice.process_event_at(&late[0], NOW + 101).is_none());
        assert!(!alice.has_session(&owner));
        assert_eq!(alice.routing_index_len(), 0);
        assert!(alice.send(&owner, b"nothing left", NOW + 102).is_err());
    }

    /// The send path enforces the same lifetime, and drops the device before
    /// encrypting anything to it.
    #[test]
    fn send_at_refuses_a_device_whose_grant_has_lapsed() {
        let mut alice = SessionManager::new(ident(0xd4));
        let owner_key = ident(0xd5);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xd6));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();
        let grant =
            OwnerAttestation::issue_until(&owner_key, bob.our_pubkey(), NOW, Some(NOW + 100))
                .unwrap();
        alice
            .receive_invite_response_with_owner_at(&invite, &response, grant.event(), NOW)
            .unwrap();
        // Seed the ratchet so alice's send chain opens, then let the grant
        // lapse and try to fan out to it.
        let seed = bob.send(alice.our_pubkey(), b"seed", NOW + 10).unwrap();
        assert!(alice.process_event(&seed[0]).is_some());
        assert_eq!(
            alice
                .send_at(&owner, b"in time", NOW + 20, NOW + 20)
                .unwrap()
                .len(),
            1
        );

        assert!(alice
            .send_at(&owner, b"too late", NOW + 101, NOW + 101)
            .is_err());
        assert!(!alice.has_session(&owner));
    }

    /// A snapshot taken while a session was alive must not resurrect it past
    /// its grant: the expiry rides the snapshot, and restore re-arms the gate.
    #[test]
    fn a_restored_session_still_remembers_its_grant_expiry() {
        let mut alice = SessionManager::new(ident(0xd7));
        let owner_key = ident(0xd8);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xd9));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();
        let grant =
            OwnerAttestation::issue_until(&owner_key, bob.our_pubkey(), NOW, Some(NOW + 100))
                .unwrap();
        alice
            .receive_invite_response_with_owner_at(&invite, &response, grant.event(), NOW)
            .unwrap();
        let snapshot = alice.snapshot();
        assert_eq!(snapshot.grant_count(), 1);

        let mut alice2 = SessionManager::new(ident(0xd7));
        alice2.restore(snapshot);
        assert!(alice2.has_session(&owner));

        let late = bob.send(alice.our_pubkey(), b"after restart", NOW + 101).unwrap();
        assert!(alice2.process_event_at(&late[0], NOW + 101).is_none());
        assert!(!alice2.has_session(&owner));
    }

    /// One owner, two devices, two grants: the sweep ends only the lapsed one.
    #[test]
    fn recheck_grants_at_ends_exactly_the_lapsed_sessions() {
        let mut alice = SessionManager::new(ident(0xda));
        let owner_key = ident(0xdb);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xdc));
        let mut carol = SessionManager::new(ident(0xdd));

        let short = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let short_response = bob.accept_invite(&short, Some(&owner), NOW).unwrap();
        let short_grant = OwnerAttestation::issue_until(
            &owner_key,
            bob.our_pubkey(),
            NOW,
            Some(NOW + 50),
        )
        .unwrap();
        alice
            .receive_invite_response_with_owner_at(
                &short,
                &short_response,
                short_grant.event(),
                NOW,
            )
            .unwrap();

        let long = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let long_response = carol.accept_invite(&long, Some(&owner), NOW).unwrap();
        let long_grant = OwnerAttestation::issue_until(
            &owner_key,
            carol.our_pubkey(),
            NOW,
            Some(NOW + 500),
        )
        .unwrap();
        alice
            .receive_invite_response_with_owner_at(&long, &long_response, long_grant.event(), NOW)
            .unwrap();

        assert_eq!(alice.devices(&owner).len(), 2);

        // Both initiators open their send chains so alice can fan out later.
        let m1 = bob.send(alice.our_pubkey(), b"bob up", NOW + 5).unwrap();
        let m2 = carol.send(alice.our_pubkey(), b"carol up", NOW + 5).unwrap();
        assert!(alice.process_event(&m1[0]).is_some());
        assert!(alice.process_event(&m2[0]).is_some());

        assert_eq!(alice.recheck_grants_at(NOW + 10), 0);
        assert_eq!(alice.recheck_grants_at(NOW + 100), 1);
        assert_eq!(alice.devices(&owner).len(), 1);
        assert_eq!(
            alice
                .send(&owner, b"survivor only", NOW + 101)
                .unwrap()
                .len(),
            1
        );
    }

    /// A grant may not exceed the lifetime the consumer honours, even though
    /// it is signed, unexpired, and names a real device. "Has an expiry" is
    /// satisfied by any date at all, so the bound is on the span.
    #[test]
    fn a_grant_longer_than_the_policy_allows_is_refused() {
        let mut alice = SessionManager::new(ident(0xfa));
        let owner_key = ident(0xfb);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xfc));

        let decade = OwnerAttestation::issue_until(
            &owner_key,
            bob.our_pubkey(),
            NOW,
            Some(NOW + 10 * 365 * 24 * 60 * 60),
        )
        .unwrap();
        assert!(!decade.is_expired_at(NOW));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();
        assert!(
            alice
                .receive_invite_response_with_owner_at(
                    &invite,
                    &response,
                    decade.event(),
                    NOW
                )
                .is_err(),
            "a decade-long grant passed a thirty-day policy"
        );

        // Widening the bound admits the very same grant.
        alice.set_grant_policy(
            GrantPolicy::default().with_max_lifetime(Some(20 * 365 * 24 * 60 * 60)),
        );
        let invite2 = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let mut bob2 = SessionManager::new(ident(0xfc));
        let response2 = bob2.accept_invite(&invite2, Some(&owner), NOW).unwrap();
        alice
            .receive_invite_response_with_owner_at(&invite2, &response2, decade.event(), NOW)
            .unwrap();
        assert!(alice.has_session(&owner));
    }

    /// A refused grant must not burn the handshake it arrived with. Otherwise
    /// a stricter policy would turn a recoverable rejection into a response
    /// the peer can never legitimately retry.
    #[test]
    fn a_policy_rejection_does_not_consume_the_handshake() {
        let mut alice = SessionManager::new(ident(0xc1));
        let owner_key = ident(0xc2);
        let owner = owner_key.public_key();
        let mut bob = SessionManager::new(ident(0xc3));

        let forever = OwnerAttestation::issue(&owner_key, bob.our_pubkey(), NOW).unwrap();
        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, Some(&owner), NOW).unwrap();

        assert!(
            alice
                .receive_invite_response_with_owner(&invite, &response, forever.event())
                .is_err()
        );

        // The owner re-issues a compliant grant for the same handshake.
        let bounded = grant(&owner_key, bob.our_pubkey(), NOW);
        alice
            .receive_invite_response_with_owner(&invite, &response, bounded.event())
            .expect("a policy rejection must not burn the response id");
        assert!(alice.has_session(&owner));
    }

    /// A grant is bound to one device: presenting a valid grant issued for a
    /// *different* device must not launder the presenting device into the
    /// owner's set.
    #[test]
    fn a_grant_for_another_device_is_rejected() {
        let mut alice = SessionManager::new(ident(0xa1));
        let owner_key = ident(0xa2);
        let owner = owner_key.public_key();

        // A real grant, but for a device that is not the responder.
        let other_device = ident(0xa3).public_key();
        let grant = grant(&owner_key, &other_device, NOW);

        let mut attacker = SessionManager::new(ident(0xa4));
        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = attacker.accept_invite(&invite, Some(&owner), NOW).unwrap();

        let result =
            alice.receive_invite_response_with_owner(&invite, &response, grant.event());
        assert!(matches!(result, Err(Nip104Error::InvalidInvite(_))));
        assert!(!alice.has_session(&owner));
    }

    /// Asking for owner grouping without a claimed owner is a caller error,
    /// not something to silently downgrade to device-keyed installation.
    #[test]
    fn owner_grouping_without_a_claim_is_rejected() {
        let mut alice = SessionManager::new(ident(0xb1));
        let owner_key = ident(0xb2);
        let mut bob = SessionManager::new(ident(0xb3));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        let grant = grant(&owner_key, bob.our_pubkey(), NOW);

        let result =
            alice.receive_invite_response_with_owner(&invite, &response, grant.event());
        assert!(matches!(result, Err(Nip104Error::InvalidInvite(_))));
    }

    /// A relay can redeliver an old invite response, and an attacker can
    /// replay one deliberately. Reprocessing it must not discard an advanced
    /// ratchet and reinstate the handshake state: that resets the replay
    /// window and disrupts a live conversation.
    #[test]
    fn a_replayed_invite_response_does_not_reset_a_live_session() {
        let mut alice = SessionManager::new(ident(0xc1));
        let mut bob = SessionManager::new(ident(0xc2));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &response).unwrap();

        // Drive the conversation forward so there is real state to lose.
        let first = bob.send(alice.our_pubkey(), b"first", NOW).unwrap();
        assert_eq!(alice.process_event(&first[0]).unwrap().plaintext, b"first");
        let reply = alice.send(bob.our_pubkey(), b"reply", NOW).unwrap();
        assert_eq!(bob.process_event(&reply[0]).unwrap().plaintext, b"reply");

        // The same response arrives again.
        let err = alice
            .receive_invite_response(&invite, &response)
            .unwrap_err();
        assert!(matches!(err, Nip104Error::InvalidInvite(_)));

        // The established session survived and still carries the conversation.
        let third = bob.send(alice.our_pubkey(), b"third", NOW).unwrap();
        assert_eq!(alice.process_event(&third[0]).unwrap().plaintext, b"third");

        // And the original first message cannot be replayed into it either.
        assert!(
            alice.process_event(&first[0]).is_none(),
            "a replayed message must not decrypt again"
        );
    }

    /// An event id names 32 bytes, and its hex spelling is not part of the
    /// signed preimage: re-spelling it leaves the signature valid. A replay set
    /// keyed on the id's text therefore does not recognise the response it
    /// already consumed, and the replay resets a live ratchet.
    #[test]
    fn a_respelled_invite_response_is_still_the_same_handshake() {
        let mut alice = SessionManager::new(ident(0xe1));
        let mut bob = SessionManager::new(ident(0xe2));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &response).unwrap();

        let first = bob.send(alice.our_pubkey(), b"first", NOW).unwrap();
        assert_eq!(alice.process_event(&first[0]).unwrap().plaintext, b"first");

        // Only the id's spelling changes. Nothing the signature covers moves,
        // so the event still verifies — that is what makes this a replay and
        // not a forgery.
        let mut respelled = response.clone();
        respelled.id = respelled.id.map(|id| id.to_uppercase());
        assert_ne!(respelled.id, response.id);
        assert!(
            nostro2::NostrEvent::verify(&respelled),
            "the respelled response must still verify, or this tests nothing"
        );

        let err = alice
            .receive_invite_response(&invite, &respelled)
            .unwrap_err();
        assert!(
            matches!(err, Nip104Error::InvalidInvite(_)),
            "a respelled id must be recognised as the consumed handshake, got {err:?}"
        );

        // The live session survived, and the consumed message stays consumed.
        let second = bob.send(alice.our_pubkey(), b"second", NOW).unwrap();
        assert_eq!(alice.process_event(&second[0]).unwrap().plaintext, b"second");
        assert!(
            alice.process_event(&first[0]).is_none(),
            "the replay reopened the window on an already-consumed message"
        );
    }

    /// A fan-out that fails partway must not leave earlier devices advanced
    /// with their events thrown away: those ratchet steps would be lost, and
    /// repeated failures would push the peer past its skip tolerance.
    #[test]
    fn a_failed_fan_out_advances_no_session() {
        let mut alice = SessionManager::new(ident(0xd1));
        let owner_key = ident(0xd2);
        let owner = owner_key.public_key();

        // Two devices under one owner, both able to send.
        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        for seed in [0xd3_u8, 0xd4] {
            let identity = ident(seed);
            let pubkey = identity.public_key();
            let grant = grant(&owner_key, &pubkey, NOW);
            let mut dev = SessionManager::new(identity);
            let resp = dev.accept_invite(&invite, Some(&owner), NOW).unwrap();
            alice
                .receive_invite_response_with_owner(&invite, &resp, grant.event())
                .unwrap();
            let up = dev.send(alice.our_pubkey(), b"up", NOW).unwrap();
            alice.process_event(&up[0]).unwrap();
        }
        assert_eq!(alice.devices(&owner).len(), 2);

        // Exhaust the *second* device's counter so planning fails after the
        // first device has already been planned.
        let device_ids = alice.devices(&owner);
        let doomed = device_ids.last().unwrap().clone();
        let before: Vec<crate::SessionState> = alice
            .sessions()
            .map(|(_, state)| state.clone())
            .collect();
        alice
            .peers
            .get_mut(&owner)
            .unwrap()
            .devices
            .get_mut(&doomed)
            .unwrap()
            .state
            .sending_chain_message_number = u32::MAX;

        let err = alice.send(&owner, b"fan out", NOW).unwrap_err();
        assert!(matches!(err, Nip104Error::ChainExhausted));

        // The healthy device's chain is exactly where it was.
        let after: Vec<crate::SessionState> = alice
            .sessions()
            .map(|(_, state)| state.clone())
            .collect();
        let healthy_before = &before[0];
        let healthy_after = &after[0];
        assert_eq!(
            healthy_before.sending_chain_message_number,
            healthy_after.sending_chain_message_number,
            "a failed fan-out advanced a session it produced no event for"
        );
        assert_eq!(healthy_before.sending_chain_key, healthy_after.sending_chain_key);
    }

    #[test]
    fn send_to_unknown_peer_errors() {
        let mut alice = SessionManager::new(ident(0x30));
        let err = alice.send("deadbeef", b"hi", NOW).unwrap_err();
        assert!(matches!(err, Nip104Error::UnknownPeer(_)));
    }

    #[test]
    fn process_ignores_foreign_and_non_message_events() {
        let mut alice = SessionManager::new(ident(0x40));
        let mut bob = SessionManager::new(ident(0x41));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &response).unwrap();
        let outbound = bob.send(alice.our_pubkey(), b"hi", NOW).unwrap();

        // A third party with no session ignores the message entirely.
        let mut stranger = SessionManager::new(ident(0x42));
        assert!(stranger.process_event(&outbound[0]).is_none());

        // Non-message kinds (e.g. the invite response itself) are ignored too.
        assert!(alice.process_event(&response).is_none());
    }

    // ── Adversarial / scale ───────────────────────────────────────

    /// One owner running many devices: a single `send` fans out one event per
    /// device, and each device's manager decrypts exactly its own copy and
    /// none of the others'.
    #[test]
    fn fan_out_to_many_devices() {
        const DEVICES: u8 = 24;
        let mut alice = SessionManager::new(ident(0x01));
        let owner_key = ident(0x02);
        let owner = owner_key.public_key();

        // Spin up DEVICES devices, all under one owner, all accepting one invite.
        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let mut devices: Vec<SessionManager<K>> = Vec::new();
        for d in 0..DEVICES {
            let device_identity = ident(0x10 + d);
            let device_pubkey = device_identity.public_key();
            let grant = grant(&owner_key, &device_pubkey, NOW);
            let mut dev = SessionManager::new(device_identity);
            let resp = dev.accept_invite(&invite, Some(&owner), NOW).unwrap();
            alice
                .receive_invite_response_with_owner(&invite, &resp, grant.event())
                .unwrap();
            // Initiator device must speak first to open its send chain.
            let up = dev.send(alice.our_pubkey(), b"up", NOW).unwrap();
            assert_eq!(alice.process_event(&up[0]).unwrap().plaintext, b"up");
            devices.push(dev);
        }
        assert_eq!(alice.devices(&owner).len(), DEVICES as usize);

        // One send → DEVICES distinct events.
        let fanned = alice.send(&owner, b"broadcast", NOW).unwrap();
        assert_eq!(fanned.len(), DEVICES as usize);

        // Each device decrypts exactly one event across the whole batch.
        for dev in &mut devices {
            let hits: Vec<_> = fanned.iter().filter_map(|e| dev.process_event(e)).collect();
            assert_eq!(hits.len(), 1, "each device takes exactly one copy");
            assert_eq!(hits[0].plaintext, b"broadcast");
        }
    }

    /// A long, turn-taking conversation through the managers: every change of
    /// speaker turns the DH ratchet, and hundreds of messages stay in sync.
    #[test]
    fn sustained_bidirectional_conversation() {
        let mut alice = SessionManager::new(ident(0x01));
        let mut bob = SessionManager::new(ident(0x02));
        let apk = alice.our_pubkey().to_owned();
        let bpk = bob.our_pubkey().to_owned();

        let invite = Invite::create_new::<K>(&apk, None).unwrap();
        let resp = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &resp).unwrap();

        // Bob (initiator) opens.
        let first = bob.send(&apk, b"hi", NOW).unwrap();
        assert_eq!(alice.process_event(&first[0]).unwrap().plaintext, b"hi");

        // 100 alternating turns.
        for i in 0..100 {
            let a_body = format!("a{i}");
            let ev = alice.send(&bpk, a_body.as_bytes(), NOW).unwrap();
            assert_eq!(
                bob.process_event(&ev[0]).unwrap().plaintext,
                a_body.as_bytes()
            );

            let b_body = format!("b{i}");
            let ev = bob.send(&apk, b_body.as_bytes(), NOW).unwrap();
            assert_eq!(
                alice.process_event(&ev[0]).unwrap().plaintext,
                b_body.as_bytes()
            );
        }
    }

    /// Replaying a captured message event is ignored: the routed session has
    /// already advanced past it (no stored skipped key for an in-order index).
    #[test]
    fn replayed_message_event_ignored() {
        let mut alice = SessionManager::new(ident(0x01));
        let mut bob = SessionManager::new(ident(0x02));
        let apk = alice.our_pubkey().to_owned();

        let invite = Invite::create_new::<K>(&apk, None).unwrap();
        let resp = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &resp).unwrap();

        let ev = bob.send(&apk, b"only once", NOW).unwrap();
        assert_eq!(alice.process_event(&ev[0]).unwrap().plaintext, b"only once");
        // Replay of the same wire event finds no session that still accepts it.
        assert!(alice.process_event(&ev[0]).is_none());
    }

    /// A message addressed to one peer must not be decryptable by an unrelated
    /// third party who holds a *different* session — trial-decrypt across
    /// sessions must not cross conversations.
    #[test]
    fn message_does_not_decrypt_under_foreign_session() {
        let mut alice = SessionManager::new(ident(0x01));
        let mut bob = SessionManager::new(ident(0x02));
        let mut mallory = SessionManager::new(ident(0x03));
        let apk = alice.our_pubkey().to_owned();
        let mpk_owner = mallory.our_pubkey().to_owned();
        let _ = mpk_owner;

        // Alice ↔ Bob session.
        let inv_b = Invite::create_new::<K>(&apk, None).unwrap();
        let rb = bob.accept_invite(&inv_b, None, NOW).unwrap();
        alice.receive_invite_response(&inv_b, &rb).unwrap();

        // Alice ↔ Mallory session (so Mallory's manager holds *a* session).
        let inv_m = Invite::create_new::<K>(&apk, None).unwrap();
        let rm = mallory.accept_invite(&inv_m, None, NOW).unwrap();
        alice.receive_invite_response(&inv_m, &rm).unwrap();

        // Bob sends to Alice; Mallory (a real peer of Alice) must not decrypt it.
        let ev = bob.send(&apk, b"for alice only", NOW).unwrap();
        assert!(mallory.process_event(&ev[0]).is_none());
        // Alice still decrypts it correctly.
        assert_eq!(
            alice.process_event(&ev[0]).unwrap().plaintext,
            b"for alice only"
        );
    }

    /// Out-of-order arrival across the manager: a later message decrypts first,
    /// then the earlier one backfills from a skipped key.
    #[test]
    fn out_of_order_events_route_and_backfill() {
        let mut alice = SessionManager::new(ident(0x01));
        let mut bob = SessionManager::new(ident(0x02));
        let apk = alice.our_pubkey().to_owned();
        let bpk = bob.our_pubkey().to_owned();

        let invite = Invite::create_new::<K>(&apk, None).unwrap();
        let resp = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &resp).unwrap();
        let first = bob.send(&apk, b"open", NOW).unwrap();
        alice.process_event(&first[0]).unwrap();

        // Alice emits three on one chain; Bob receives 1, 3, then 2.
        let e1 = alice.send(&bpk, b"m1", NOW).unwrap().pop().unwrap();
        let e2 = alice.send(&bpk, b"m2", NOW).unwrap().pop().unwrap();
        let e3 = alice.send(&bpk, b"m3", NOW).unwrap().pop().unwrap();
        assert_eq!(bob.process_event(&e1).unwrap().plaintext, b"m1");
        assert_eq!(bob.process_event(&e3).unwrap().plaintext, b"m3");
        assert_eq!(bob.process_event(&e2).unwrap().plaintext, b"m2");
    }

    /// The routing index must stay correct as the ratchet turns: across many
    /// changes of speaker (each rotating the sender's DH key), every inbound
    /// event still routes to the right session. Equivalent behaviour to the
    /// old trial-decrypt loop, now O(log n).
    #[test]
    fn routing_index_tracks_ratchet_turns() {
        let mut alice = SessionManager::new(ident(0x01));
        let mut bob = SessionManager::new(ident(0x02));
        let apk = alice.our_pubkey().to_owned();
        let bpk = bob.our_pubkey().to_owned();

        let invite = Invite::create_new::<K>(&apk, None).unwrap();
        let resp = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &resp).unwrap();
        let first = bob.send(&apk, b"open", NOW).unwrap();
        alice.process_event(&first[0]).unwrap();

        // Alternate speakers many times — each turn rotates a DH key, so the
        // index must be refreshed on every receive.
        for i in 0..40 {
            let a = format!("a{i}");
            let ea = alice.send(&bpk, a.as_bytes(), NOW).unwrap();
            assert_eq!(bob.process_event(&ea[0]).unwrap().plaintext, a.as_bytes());
            let b = format!("b{i}");
            let eb = bob.send(&apk, b.as_bytes(), NOW).unwrap();
            assert_eq!(alice.process_event(&eb[0]).unwrap().plaintext, b.as_bytes());
        }
    }

    /// The routing index is derived from each session's accepted-sender set,
    /// so a session that strands one chain per ratchet turn grows the index by
    /// a row per turn too. The index has no bound of its own and needs none:
    /// bounding the chains bounds what the index is built from.
    ///
    /// Every row is a key an unauthenticated sender can address, so this is
    /// the surface where the growth is reachable from the network.
    #[test]
    fn the_routing_index_does_not_grow_with_stranded_chains() {
        let mut alice = SessionManager::new(ident(0x01));
        let mut bob = SessionManager::new(ident(0x02));
        let apk = alice.our_pubkey().to_owned();
        let bpk = bob.our_pubkey().to_owned();

        let invite = Invite::create_new::<K>(&apk, None).unwrap();
        let resp = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &resp).unwrap();
        let first = bob.send(&apk, b"open", NOW).unwrap();
        alice.process_event(&first[0]).unwrap();

        // Each round Bob drops one of Alice's messages, then replies - so
        // Alice's side strands a chain per turn, and Bob's index grows with
        // the senders he will still accept.
        for i in 0..100 {
            let _never_delivered = alice.send(&bpk, b"dropped", NOW).unwrap();
            let seen = alice.send(&bpk, format!("seen{i}").as_bytes(), NOW).unwrap();
            bob.process_event(&seen[0]).unwrap();

            let reply = bob.send(&apk, b"reply", NOW).unwrap();
            alice.process_event(&reply[0]).unwrap();
        }

        assert!(
            bob.routing_index_len() <= crate::MAX_CHAINS + 2,
            "the routing index grew with stranded chains: {} rows after 100 turns",
            bob.routing_index_len()
        );
    }

    /// After a ratchet turn, a *late* message from the previous sending chain
    /// (old DH key) must still route and decrypt — the index keeps the old
    /// sender reachable via the banked skipped key.
    #[test]
    fn routing_index_keeps_old_chain_reachable() {
        let mut alice = SessionManager::new(ident(0x01));
        let mut bob = SessionManager::new(ident(0x02));
        let apk = alice.our_pubkey().to_owned();
        let bpk = bob.our_pubkey().to_owned();

        let invite = Invite::create_new::<K>(&apk, None).unwrap();
        let resp = bob.accept_invite(&invite, None, NOW).unwrap();
        alice.receive_invite_response(&invite, &resp).unwrap();
        let first = bob.send(&apk, b"open", NOW).unwrap();
        alice.process_event(&first[0]).unwrap();

        // Alice sends two on her current chain; capture both events.
        let e1 = alice.send(&bpk, b"old-1", NOW).unwrap().pop().unwrap();
        let e2 = alice.send(&bpk, b"old-2", NOW).unwrap().pop().unwrap();

        // Bob reads only the second → ratchet turns, e1's sender becomes a
        // skipped key. Bob replies, turning his own ratchet too.
        assert_eq!(bob.process_event(&e2).unwrap().plaintext, b"old-2");
        let reply = bob.send(&apk, b"hi back", NOW).unwrap();
        alice.process_event(&reply[0]).unwrap();

        // The late e1 (old DH key) still routes and decrypts from the index.
        assert_eq!(bob.process_event(&e1).unwrap().plaintext, b"old-1");
    }

    /// Replacing a session via `install_session` must purge the old session's
    /// stale index rows, so an event for the *replaced* session no longer
    /// routes to the wrong (or a dead) slot.
    #[test]
    fn reinstalling_session_clears_stale_index_rows() {
        let mut alice = SessionManager::new(ident(0x01));
        let mut bob = SessionManager::new(ident(0x02));
        let apk = alice.our_pubkey().to_owned();

        let invite = Invite::create_new::<K>(&apk, None).unwrap();
        let resp = bob.accept_invite(&invite, None, NOW).unwrap();
        let peer = alice.receive_invite_response(&invite, &resp).unwrap();
        let ev = bob.send(&apk, b"hello", NOW).unwrap();

        // Overwrite Alice's session for that peer/device with a brand-new,
        // unrelated session (different ephemeral keys).
        let mut carol = SessionManager::new(ident(0x03));
        let inv2 = Invite::create_new::<K>(&apk, None).unwrap();
        let resp2 = carol.accept_invite(&inv2, None, NOW).unwrap();
        let (replacement, _rec) = inv2.receive::<K>(&resp2, &ident(0x01)).unwrap();
        let device = alice.devices(&peer).pop().unwrap();
        alice.install_session(&peer, &device, replacement);

        // Bob's original event no longer routes anywhere (its sender was purged).
        assert!(alice.process_event(&ev[0]).is_none());
    }

    #[test]
    fn install_and_introspection() {
        let mut alice = SessionManager::new(ident(0x50));
        let mut bob = SessionManager::new(ident(0x51));

        assert_eq!(alice.session_count(), 0);
        assert!(!alice.has_session(bob.our_pubkey()));

        let invite = Invite::create_new::<K>(alice.our_pubkey(), None).unwrap();
        let response = bob.accept_invite(&invite, None, NOW).unwrap();
        let peer = alice.receive_invite_response(&invite, &response).unwrap();

        assert_eq!(alice.session_count(), 1);
        assert!(alice.has_session(&peer));
        assert_eq!(alice.peers().count(), 1);
        assert_eq!(alice.devices(&peer), vec![bob.our_pubkey().to_owned()]);
    }
}
