//! Secret hygiene: keeping key material out of logs and out of freed memory.
//!
//! Deriving `Debug` on a type that owns key material makes every log line,
//! `dbg!`, panic message, and error report a potential key-disclosure
//! channel. The placeholder types here are what hand-written `Debug` impls
//! substitute for the real values.
//!
//! [`SecretSlot`] covers the other direction: a secret that is replaced
//! rather than dropped never reaches its owner's `Drop`, so it has to be
//! wiped at the point of replacement.

use std::collections::BTreeMap;

use zeroize::Zeroize as _;

/// Stands in for a single secret value.
pub struct Secret;

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Stands in for an optional secret, preserving only whether one is present.
pub struct OptionalSecret(pub bool);

impl OptionalSecret {
    const fn present(&self) -> bool {
        self.0
    }
}

impl std::fmt::Debug for OptionalSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.present() {
            f.write_str("Some(<redacted>)")
        } else {
            f.write_str("None")
        }
    }
}

/// Stands in for a collection of secrets, preserving only its size.
pub struct SecretCount(pub usize);

impl SecretCount {
    const fn len(&self) -> usize {
        self.0
    }
}

impl std::fmt::Debug for SecretCount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} redacted>", self.len())
    }
}

/// Stands in for recovered plaintext, preserving only its length.
pub struct Plaintext(pub usize);

impl Plaintext {
    const fn len(&self) -> usize {
        self.0
    }
}

impl std::fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} redacted bytes>", self.len())
    }
}

/// Replace a stored secret, wiping the value being discarded.
///
/// Plain assignment drops the old `String` with its bytes intact: an owner's
/// `Drop` only ever runs on whatever value is present at the end, so every
/// superseded chain key would survive in freed memory. Ratchets replace their
/// keys on every message, which is precisely where forward secrecy is
/// supposed to come from.
///
/// This reduces the window in which a secret sits in freed memory. It cannot
/// defeat copies the compiler or allocator made elsewhere, swap, or a core
/// dump.
pub struct SecretSlot;

impl SecretSlot {
    /// Overwrite `slot`, zeroizing the previous contents.
    pub fn replace(slot: &mut String, next: String) {
        slot.zeroize();
        *slot = next;
    }

    /// Overwrite an optional secret, zeroizing whatever it held.
    pub fn replace_opt(slot: &mut Option<String>, next: Option<String>) {
        if let Some(previous) = slot.as_mut() {
            previous.zeroize();
        }
        *slot = next;
    }

    /// Take a secret out of a map, wiping the copy left behind.
    pub fn take_from(map: &mut BTreeMap<u32, String>, index: u32) -> Option<String> {
        let mut value = map.remove(&index)?;
        let out = value.clone();
        value.zeroize();
        Some(out)
    }

    /// Drop a secret from a map, wiping it rather than freeing it intact.
    pub fn evict(map: &mut BTreeMap<u32, String>, index: u32) {
        if let Some(mut value) = map.remove(&index) {
            value.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_never_renders_a_value() {
        assert_eq!(format!("{Secret:?}"), "<redacted>");
    }

    #[test]
    fn an_optional_secret_reveals_only_presence() {
        assert_eq!(format!("{:?}", OptionalSecret(true)), "Some(<redacted>)");
        assert_eq!(format!("{:?}", OptionalSecret(false)), "None");
    }

    #[test]
    fn a_secret_count_reveals_only_size() {
        assert_eq!(format!("{:?}", SecretCount(3)), "<3 redacted>");
    }

    #[test]
    fn plaintext_reveals_only_length() {
        assert_eq!(format!("{:?}", Plaintext(11)), "<11 redacted bytes>");
    }

    /// The wipe itself is not observable through safe Rust once the
    /// allocation is freed, so this pins the part that is checkable: the
    /// replacement lands, and a taken secret is the one that was stored.
    #[test]
    fn a_secret_slot_replaces_and_takes() {
        let mut slot = "old-secret".to_owned();
        SecretSlot::replace(&mut slot, "new-secret".to_owned());
        assert_eq!(slot, "new-secret");

        let mut opt = Some("old".to_owned());
        SecretSlot::replace_opt(&mut opt, Some("new".to_owned()));
        assert_eq!(opt.as_deref(), Some("new"));
        SecretSlot::replace_opt(&mut opt, None);
        assert_eq!(opt, None);

        let mut map = BTreeMap::new();
        map.insert(7_u32, "banked".to_owned());
        assert_eq!(
            SecretSlot::take_from(&mut map, 7).as_deref(),
            Some("banked")
        );
        assert!(map.is_empty(), "taking must remove the entry");
        assert_eq!(SecretSlot::take_from(&mut map, 7), None);

        map.insert(9_u32, "evicted".to_owned());
        SecretSlot::evict(&mut map, 9);
        assert!(map.is_empty());
        // Evicting an absent index is a no-op, not a panic.
        SecretSlot::evict(&mut map, 9);
    }
}
