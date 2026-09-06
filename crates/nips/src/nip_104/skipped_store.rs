//! NIP-104 — the bounded store of skipped message keys.
//!
//! Out-of-order delivery needs the receiver to bank the message keys it
//! stepped past, so a straggler can still be read when it lands. Those keys
//! are grouped by the sender DH key whose chain they came from, and each
//! chain's keys are capped at [`MAX_SKIP`].
//!
//! Capping each chain does not cap the store. Every DH ratchet turn opens a
//! *new* chain, and a chain that still holds a key for a message that never
//! arrives is never emptied — so it is never removed. A conversation that
//! turns the ratchet often enough accumulates one orphaned chain per turn,
//! each holding key material, and each one widening the set of senders the
//! session will accept.
//!
//! The bound has to be on the number of chains as well as the keys within
//! them. [`SkippedStore`] owns both, so no caller has to remember to prune.

use std::collections::BTreeMap;

use super::{MAX_SKIP, SkippedKeysEntry};
use crate::redact::SecretSlot;

/// Maximum number of distinct sender chains retained at once.
///
/// A chain is opened per DH ratchet turn, so this is a bound on how far back
/// in the conversation an out-of-order message can still be read. Ten covers
/// reordering across several ratchet turns — far more than a network reorders
/// in practice — while keeping the worst case at
/// `MAX_CHAINS * MAX_SKIP` keys rather than unbounded.
pub const MAX_CHAINS: usize = 10;

/// Skipped message keys, grouped by the sender DH key they were derived under
/// and bounded in both directions.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SkippedStore {
    chains: BTreeMap<String, SkippedKeysEntry>,
    /// Sender chains in the order they were opened; the front is the oldest.
    ///
    /// A `BTreeMap` orders by hex key, which is arbitrary with respect to age,
    /// so evicting "the first chain" would evict whichever chain happened to
    /// sort lowest. Insertion order is what makes eviction mean *oldest*.
    order: Vec<String>,
}

impl std::fmt::Debug for SkippedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SkippedStore")
            .field("chains", &crate::redact::SecretCount(self.chains.len()))
            .field("order", &self.order.len())
            .finish()
    }
}

impl SkippedStore {
    /// Number of sender chains held.
    #[must_use]
    pub fn chain_count(&self) -> usize {
        self.chains.len()
    }

    /// Total number of banked message keys across every chain.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.chains.values().map(|e| e.message_keys.len()).sum()
    }

    /// Whether nothing is banked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.chains.is_empty()
    }

    /// Whether `sender` has a chain here.
    #[must_use]
    pub fn contains_chain(&self, sender: &str) -> bool {
        self.chains.contains_key(sender)
    }

    /// The sender DH keys with banked chains.
    pub fn senders(&self) -> impl Iterator<Item = &String> {
        self.chains.keys()
    }

    /// Read-only view of the chains, for persistence.
    pub fn chains(&self) -> impl Iterator<Item = (&String, &SkippedKeysEntry)> {
        self.chains.iter()
    }

    /// Bank `key` at `index` under `sender`, opening the chain if needed and
    /// evicting the oldest chain once [`MAX_CHAINS`] is exceeded.
    pub fn insert(&mut self, sender: &str, index: u32, key: String) {
        if !self.chains.contains_key(sender) {
            self.order.push(sender.to_owned());
        }
        let entry = self.chains.entry(sender.to_owned()).or_default();
        entry.message_keys.insert(index, key);
        Self::prune_keys(&mut entry.message_keys);
        self.prune_chains();
    }

    /// Take the key banked at `index` under `sender`, wiping the copy left
    /// behind and closing the chain if that was its last key.
    pub fn take(&mut self, sender: &str, index: u32) -> Option<String> {
        let entry = self.chains.get_mut(sender)?;
        let out = SecretSlot::take_from(&mut entry.message_keys, index)?;
        if entry.message_keys.is_empty() {
            self.remove_chain(sender);
        }
        Some(out)
    }

    /// Drop `sender`'s chain, wiping every key it held.
    pub fn remove_chain(&mut self, sender: &str) {
        if let Some(mut entry) = self.chains.remove(sender) {
            for key in entry.message_keys.values_mut() {
                zeroize::Zeroize::zeroize(key);
            }
        }
        self.order.retain(|s| s != sender);
    }

    /// Rebuild from persisted chains, applying the same bounds a live store
    /// enforces.
    ///
    /// A snapshot taken before the bounds existed, or hand-built by a caller,
    /// must not reintroduce an unbounded store on restore.
    pub fn restore<I>(chains: I) -> Self
    where
        I: IntoIterator<Item = (String, SkippedKeysEntry)>,
    {
        let mut store = Self::default();
        for (sender, mut entry) in chains {
            if entry.message_keys.is_empty() {
                continue;
            }
            Self::prune_keys(&mut entry.message_keys);
            store.order.push(sender.clone());
            store.chains.insert(sender, entry);
        }
        store.prune_chains();
        store
    }

    /// Evict oldest-first until at most [`MAX_CHAINS`] remain.
    fn prune_chains(&mut self) {
        while self.chains.len() > MAX_CHAINS {
            let Some(oldest) = self.order.first().cloned() else {
                break;
            };
            self.remove_chain(&oldest);
        }
    }

    /// Bound one chain's keys to [`MAX_SKIP`], evicting the lowest indices.
    fn prune_keys(map: &mut BTreeMap<u32, String>) {
        while map.len() > MAX_SKIP {
            let Some(first) = map.keys().next().copied() else {
                break;
            };
            SecretSlot::evict(map, first);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with_chains(n: usize) -> SkippedStore {
        let mut store = SkippedStore::default();
        for i in 0..n {
            store.insert(&format!("sender-{i:04}"), 0, format!("key-{i}"));
        }
        store
    }

    /// The finding: each DH ratchet turn opens a chain, and a chain holding a
    /// key for a message that never arrives is never emptied, so it is never
    /// removed. Capping keys per chain does not cap the number of chains.
    #[test]
    fn the_store_stops_growing_at_the_chain_bound() {
        let store = store_with_chains(200);

        assert_eq!(
            store.chain_count(),
            MAX_CHAINS,
            "chains grew without bound: {} held",
            store.chain_count()
        );
        assert_eq!(store.key_count(), MAX_CHAINS);
    }

    /// Eviction must drop the *oldest* chain. A `BTreeMap` orders by hex key,
    /// which is unrelated to age, so evicting the map's first entry would
    /// discard whichever chain happened to sort lowest - possibly the newest.
    #[test]
    fn eviction_drops_the_oldest_chain_not_the_lowest_sorted_one() {
        let mut store = SkippedStore::default();
        // Inserted newest-first by sort order, so age and sort order disagree.
        for i in (0..MAX_CHAINS).rev() {
            store.insert(&format!("sender-{i:04}"), 0, format!("key-{i}"));
        }
        assert_eq!(store.chain_count(), MAX_CHAINS);

        store.insert("sender-9999", 0, "newest".to_owned());

        assert!(
            !store.contains_chain(&format!("sender-{:04}", MAX_CHAINS - 1)),
            "the oldest chain survived eviction"
        );
        assert!(
            store.contains_chain("sender-0000"),
            "a newer chain was evicted in place of the oldest"
        );
        assert!(store.contains_chain("sender-9999"));
        assert_eq!(store.chain_count(), MAX_CHAINS);
    }

    /// Bounding must not break what the store is for: a key banked and still
    /// within the window is returned exactly once.
    #[test]
    fn a_banked_key_is_returned_once_and_then_gone() {
        let mut store = SkippedStore::default();
        store.insert("alice", 7, "banked".to_owned());

        assert_eq!(store.take("alice", 7).as_deref(), Some("banked"));
        assert_eq!(store.take("alice", 7), None);
        assert!(
            !store.contains_chain("alice"),
            "an emptied chain must close rather than linger as an accepted sender"
        );
        assert!(store.is_empty());
    }

    #[test]
    fn taking_from_an_unknown_chain_or_index_is_not_an_error() {
        let mut store = SkippedStore::default();
        store.insert("alice", 1, "one".to_owned());

        assert_eq!(store.take("bob", 1), None);
        assert_eq!(store.take("alice", 2), None);
        assert_eq!(store.chain_count(), 1);
    }

    /// Keys within one chain stay bounded, and the oldest indices go first -
    /// the straggler least likely to still arrive.
    #[test]
    fn one_chain_stays_bounded_and_evicts_its_lowest_indices() {
        let mut store = SkippedStore::default();
        for index in 0..u32::try_from(MAX_SKIP).unwrap() + 50 {
            store.insert("alice", index, format!("key-{index}"));
        }

        assert_eq!(store.chain_count(), 1);
        assert_eq!(store.key_count(), MAX_SKIP);
        assert_eq!(store.take("alice", 0), None, "lowest index should be gone");
        assert!(
            store
                .take("alice", u32::try_from(MAX_SKIP).unwrap() + 49)
                .is_some()
        );
    }

    /// Restore applies the same bounds as a live store. Otherwise a snapshot
    /// taken before the bound existed would reintroduce it on the next start.
    #[test]
    fn restore_bounds_a_snapshot_that_was_never_bounded() {
        let oversized: Vec<(String, SkippedKeysEntry)> = (0..200)
            .map(|i| {
                let mut entry = SkippedKeysEntry::default();
                entry.message_keys.insert(0, format!("key-{i}"));
                (format!("sender-{i:04}"), entry)
            })
            .collect();

        let store = SkippedStore::restore(oversized);

        assert_eq!(
            store.chain_count(),
            MAX_CHAINS,
            "restore reintroduced an unbounded store"
        );
    }

    /// An empty chain is not a chain. Carrying one would keep its sender in
    /// the accepted set while it can decrypt nothing.
    #[test]
    fn restore_drops_empty_chains() {
        let mut populated = SkippedKeysEntry::default();
        populated.message_keys.insert(3, "real".to_owned());

        let store = SkippedStore::restore([
            ("empty".to_owned(), SkippedKeysEntry::default()),
            ("populated".to_owned(), populated),
        ]);

        assert_eq!(store.chain_count(), 1);
        assert!(!store.contains_chain("empty"));
        assert!(store.contains_chain("populated"));
    }

    #[test]
    fn debug_never_renders_banked_keys() {
        let mut store = SkippedStore::default();
        store.insert("alice", 1, "super-secret-key-material".to_owned());

        let rendered = format!("{store:?}");
        assert!(
            !rendered.contains("super-secret-key-material"),
            "Debug leaked a banked message key: {rendered}"
        );
    }
}
