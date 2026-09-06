//! Whole-manager persistence.
//!
//! A [`super::SessionManager`] holds two kinds of state that must survive a
//! restart *together*: the per-device ratchets, and the record of which invite
//! responses have already been consumed. Persisting only the ratchets loses the
//! handshake history, and a response replayed after the restart rebuilds the
//! initial responder state over a live chain — the same rollback the in-memory
//! replay set exists to prevent.
//!
//! [`ManagerSnapshot`] is the unit that keeps them together, so a caller cannot
//! save half the state by accident.

use super::SessionState;

/// Identifies one session: its peer (owner) key and device id.
type SessionSlot = (String, String);

/// Everything needed to rebuild a [`super::SessionManager`] except its identity
/// keypair, which the caller already holds and must supply separately.
///
/// Produced by [`super::SessionManager::snapshot`] and consumed by
/// [`super::SessionManager::restore`].
#[derive(Debug, Clone, Default)]
pub struct ManagerSnapshot {
    /// Every held session, as `((peer, device_id), state)`.
    pub sessions: Vec<(SessionSlot, SessionState)>,
    /// Canonical ids of invite responses already consumed.
    ///
    /// Restored alongside the sessions: without it a replayed response resets a
    /// restored ratchet, which is the whole reason the set is tracked.
    pub consumed_responses: Vec<nostro2::NostrEventId>,
    /// Revocation cutoffs, as `((owner, device), revoked_at)`.
    ///
    /// Carried for the same reason as the consumed responses: a revocation the
    /// manager forgets across a restart is a revocation a stale grant outlives,
    /// because the restored manager would accept that grant on the next
    /// handshake.
    pub revocations: Vec<(SessionSlot, i64)>,
    /// Grant expiries backing live sessions, as `((owner, device), expires_at)`.
    ///
    /// Persisted with the sessions for the same reason the other history is: a
    /// grant that lapses while the manager is down must still be dead on
    /// restore, and a session restored without its expiry would live forever
    /// again.
    pub grants: Vec<(SessionSlot, i64)>,
}

impl ManagerSnapshot {
    /// Number of sessions carried.
    #[must_use]
    pub const fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Number of consumed invite responses carried.
    #[must_use]
    pub const fn consumed_count(&self) -> usize {
        self.consumed_responses.len()
    }

    /// Number of revocation cutoffs carried.
    #[must_use]
    pub const fn revocation_count(&self) -> usize {
        self.revocations.len()
    }

    /// Number of grant expiries carried.
    #[must_use]
    pub const fn grant_count(&self) -> usize {
        self.grants.len()
    }

    /// Whether the snapshot holds no sessions, handshake history, revocations,
    /// or grant expiries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.sessions.is_empty()
            && self.consumed_responses.is_empty()
            && self.revocations.is_empty()
            && self.grants.is_empty()
    }
}
