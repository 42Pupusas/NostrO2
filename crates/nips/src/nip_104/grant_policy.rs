//! NIP-104 — what a consumer will accept in an owner grant.
//!
//! [`super::OwnerAttestation`] answers *"did this owner authorize this
//! device?"*. That is a question about the signature, and it is the only
//! question the attestation itself can answer. It cannot answer *"is this
//! grant one I am willing to honour?"*, because that is the consumer's policy,
//! not the issuer's.
//!
//! The distinction matters because every knob on a grant is set by the party
//! the grant benefits. An owner issues its own expiry, so an owner may issue
//! none at all — and a grant with no expiry authorizes its device until the
//! owner key is retired, which for a lost or stolen phone means indefinitely.
//! Nor is "carries an expiry" worth much on its own: `i64::MAX` is an expiry.
//! A consumer that wants bounded authorization has to say what bound it wants
//! and enforce it itself.
//!
//! [`GrantPolicy`] is that statement, kept apart from the attestation so the
//! rules live in one place instead of being re-derived at each call site.
//! [`GrantPolicy::default`] is deliberately strict: an unbounded grant is
//! refused, and a bounded one may not outlive [`DEFAULT_MAX_LIFETIME`]. A
//! caller that genuinely wants the old accept-anything behaviour asks for it
//! by name with [`GrantPolicy::permissive`].

use super::{Nip104Error, OwnerAttestation, Result};

/// Longest grant lifetime [`GrantPolicy::default`] will honour: 30 days.
///
/// Chosen to be short enough that a device lost and never reported still falls
/// out of the owner's set within a month, and long enough that re-issuing is
/// a routine background chore rather than a daily interruption.
pub const DEFAULT_MAX_LIFETIME: i64 = 30 * 24 * 60 * 60;

/// The rules a consumer applies to an owner grant before honouring it.
///
/// Build one with [`GrantPolicy::default`] (strict) or
/// [`GrantPolicy::permissive`] (accepts any validly signed grant), then adjust
/// with the builder methods. Hand it to a
/// [`SessionManager`](super::SessionManager) with
/// [`SessionManager::set_grant_policy`](super::SessionManager::set_grant_policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantPolicy {
    /// Refuse a grant that carries no expiration at all.
    require_expiry: bool,
    /// Longest `expires_at - created_at` this consumer will honour.
    max_lifetime: Option<i64>,
}

impl Default for GrantPolicy {
    /// Strict: every grant must expire, and none may run longer than
    /// [`DEFAULT_MAX_LIFETIME`].
    ///
    /// The permissive reading is the one that lets a lost device stay
    /// authorized forever, so it is not the one you get by not choosing.
    fn default() -> Self {
        Self {
            require_expiry: true,
            max_lifetime: Some(DEFAULT_MAX_LIFETIME),
        }
    }
}

impl GrantPolicy {
    /// Accept any grant whose signature and identities check out, regardless
    /// of expiry — the behaviour before this policy existed.
    ///
    /// Expiry is still honoured when the grant *carries* one; this only stops
    /// the consumer from demanding it. Reach for this when interoperating with
    /// an issuer you do not control and cannot ask to re-issue.
    #[must_use]
    pub const fn permissive() -> Self {
        Self {
            require_expiry: false,
            max_lifetime: None,
        }
    }

    /// Whether a grant with no expiration is refused.
    #[must_use]
    pub const fn requires_expiry(&self) -> bool {
        self.require_expiry
    }

    /// The longest grant lifetime honoured, if bounded.
    #[must_use]
    pub const fn max_lifetime(&self) -> Option<i64> {
        self.max_lifetime
    }

    /// Set whether a grant must carry an expiration.
    #[must_use]
    pub const fn requiring_expiry(mut self, require: bool) -> Self {
        self.require_expiry = require;
        self
    }

    /// Set the longest grant lifetime honoured; `None` removes the bound.
    ///
    /// A lifetime bound without [`Self::requiring_expiry`] is porous: a grant
    /// carrying no expiry has no lifetime to measure, so it passes the bound
    /// by having no end at all.
    #[must_use]
    pub const fn with_max_lifetime(mut self, max_lifetime: Option<i64>) -> Self {
        self.max_lifetime = max_lifetime;
        self
    }

    /// Whether `grant` is acceptable to this consumer at `now` (unix seconds).
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if the grant has expired, expires before
    /// it was issued, carries no expiry where one is required, or runs longer
    /// than [`Self::max_lifetime`].
    pub fn check(&self, grant: &OwnerAttestation, now: i64) -> Result<()> {
        self.check_at(grant, Some(now))
    }

    /// Whether `grant` is acceptable where no clock is available.
    ///
    /// Every rule but the lapse check is enforced: whether a grant *carries* a
    /// bounded expiry, and how long it runs, are both properties of the signed
    /// event rather than of the current time. A grant that has already expired
    /// still passes here, because nothing here can know that it has.
    ///
    /// # Errors
    /// As [`Self::check`], minus the expiry check it has no clock to make.
    pub fn check_without_clock(&self, grant: &OwnerAttestation) -> Result<()> {
        self.check_at(grant, None)
    }

    /// Shared body: `now` is `None` when the caller has no clock, which skips
    /// only the lapse check.
    fn check_at(&self, grant: &OwnerAttestation, now: Option<i64>) -> Result<()> {
        let Some(expires_at) = grant.expires_at() else {
            if self.require_expiry {
                return Err(Nip104Error::InvalidInvite(
                    "owner attestation carries no expiry and this consumer requires one".into(),
                ));
            }
            return Ok(());
        };

        if now.is_some_and(|now| grant.is_expired_at(now)) {
            return Err(Nip104Error::InvalidInvite(
                "owner attestation has expired".into(),
            ));
        }

        let issued_at = grant.event().created_at;
        // A grant that lapses before it was issued is never valid at any
        // instant; refusing it here beats silently computing a negative
        // lifetime that slips under any positive bound.
        let Some(lifetime) = expires_at.checked_sub(issued_at).filter(|span| *span > 0) else {
            return Err(Nip104Error::InvalidInvite(
                "owner attestation expires no later than it was issued".into(),
            ));
        };

        if let Some(max) = self.max_lifetime
            && lifetime > max
        {
            return Err(Nip104Error::InvalidInvite(format!(
                "owner attestation runs {lifetime}s, longer than the {max}s this consumer honours"
            )));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostro2_traits::{NostrKeypair as _, NostrSigner as _};

    type K = crate::tests::NipTester;

    fn ident(seed: u8) -> K {
        K::from_secret_bytes(&[seed; 32]).unwrap()
    }

    const NOW: i64 = 1_700_000_000;

    fn grant(expires_at: Option<i64>) -> OwnerAttestation {
        OwnerAttestation::issue_until(&ident(0x40), &ident(0x41).public_key(), NOW, expires_at)
            .unwrap()
    }

    /// The finding this type exists for: an unbounded grant outlives the
    /// device it authorizes, so the default must not take it.
    #[test]
    fn the_default_policy_refuses_a_grant_that_never_expires() {
        let policy = GrantPolicy::default();
        assert!(policy.requires_expiry());
        assert_eq!(policy.max_lifetime(), Some(DEFAULT_MAX_LIFETIME));

        let err = policy.check(&grant(None), NOW).unwrap_err();
        assert!(matches!(err, Nip104Error::InvalidInvite(_)), "got {err:?}");

        policy
            .check(&grant(Some(NOW + 3600)), NOW)
            .expect("a short bounded grant is exactly what the default wants");
    }

    /// "Carries an expiry" is trivially satisfied by naming a date past the
    /// heat death of the universe, so the bound has to be on the span.
    #[test]
    fn an_absurdly_long_grant_does_not_pass_by_merely_having_an_expiry() {
        let policy = GrantPolicy::default();

        let forever = grant(Some(i64::MAX));
        assert!(forever.expires_at().is_some());
        assert!(!forever.is_expired_at(NOW));
        assert!(
            policy.check(&forever, NOW).is_err(),
            "a grant with a nominal expiry centuries out passed the lifetime bound"
        );

        let just_over = grant(Some(NOW + DEFAULT_MAX_LIFETIME + 1));
        assert!(policy.check(&just_over, NOW).is_err());

        // The bound is inclusive: a grant of exactly the maximum is honoured.
        let exactly = grant(Some(NOW + DEFAULT_MAX_LIFETIME));
        policy.check(&exactly, NOW).unwrap();
    }

    #[test]
    fn a_lapsed_grant_is_refused_under_every_policy() {
        let expiry = NOW + 60;
        let lapsed = grant(Some(expiry));

        for policy in [GrantPolicy::default(), GrantPolicy::permissive()] {
            policy.check(&lapsed, expiry - 1).unwrap();
            assert!(
                policy.check(&lapsed, expiry).is_err(),
                "expiry is inclusive: at the stated second the grant is spent"
            );
            assert!(policy.check(&lapsed, expiry + 86_400).is_err());
        }
    }

    /// The permissive policy is the old behaviour, available by name so the
    /// choice to accept unbounded grants is visible in the caller's code.
    #[test]
    fn the_permissive_policy_accepts_an_unbounded_grant() {
        let policy = GrantPolicy::permissive();
        assert!(!policy.requires_expiry());
        assert_eq!(policy.max_lifetime(), None);

        policy.check(&grant(None), NOW).unwrap();
        policy.check(&grant(Some(i64::MAX)), NOW).unwrap();
    }

    /// A grant that lapses before it was issued is valid at no instant at all.
    /// Its negative lifetime would otherwise slip under any positive bound.
    #[test]
    fn a_grant_that_expires_before_it_was_issued_is_refused() {
        let backwards = grant(Some(NOW - 60));
        assert!(GrantPolicy::default().check(&backwards, NOW - 120).is_err());
        assert!(
            GrantPolicy::permissive()
                .check(&backwards, NOW - 120)
                .is_err(),
            "even the permissive policy must refuse an incoherent grant"
        );

        let same_instant = grant(Some(NOW));
        assert!(
            GrantPolicy::default()
                .check(&same_instant, NOW - 1)
                .is_err()
        );
    }

    /// A manager with no clock can still tell an unbounded grant from a
    /// bounded one, and a century-long grant from a week-long one. Only the
    /// question "has it lapsed *yet*" needs the time.
    #[test]
    fn the_clockless_check_still_enforces_everything_but_the_lapse() {
        let policy = GrantPolicy::default();

        assert!(
            policy.check_without_clock(&grant(None)).is_err(),
            "a clockless consumer can still see that a grant is unbounded"
        );
        assert!(
            policy.check_without_clock(&grant(Some(i64::MAX))).is_err(),
            "a clockless consumer can still measure the lifetime"
        );
        assert!(
            policy.check_without_clock(&grant(Some(NOW - 60))).is_err(),
            "an incoherent grant needs no clock to refuse"
        );

        // The honest limit: a well-formed grant that has since lapsed passes,
        // because nothing here can know that it has.
        let lapsed = grant(Some(NOW + 3600));
        policy.check_without_clock(&lapsed).unwrap();
        assert!(policy.check(&lapsed, NOW + 7200).is_err());
    }

    #[test]
    fn the_builders_compose_without_reaching_for_the_fields() {
        let policy = GrantPolicy::default()
            .requiring_expiry(false)
            .with_max_lifetime(Some(3600));

        assert!(!policy.requires_expiry());
        assert_eq!(policy.max_lifetime(), Some(3600));

        policy.check(&grant(None), NOW).unwrap();
        policy.check(&grant(Some(NOW + 3600)), NOW).unwrap();
        assert!(policy.check(&grant(Some(NOW + 3601)), NOW).is_err());
    }
}
