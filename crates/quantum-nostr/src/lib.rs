#![warn(
    clippy::all,
    clippy::missing_errors_doc,
    clippy::style,
    clippy::pedantic,
    clippy::nursery
)]
//! # `quantum-nostr`
//!
//! Experimental Nostr events signed with SLH-DSA-SHA2-128s (FIPS 205,
//! formerly SPHINCS+), a stateless hash-based signature scheme. Its security
//! rests only on SHA-256, with no elliptic-curve or lattice assumptions.
//!
//! The event shape and id are unchanged from NIP-01: the id is still the
//! SHA-256 of `[0, pubkey, created_at, kind, tags, content]`, and the pubkey
//! is still 32 bytes (64 hex chars). Only the signature changes:
//!
//! | | NIP-01 (BIP-340) | `quantum-nostr` |
//! |---|---|---|
//! | pubkey | 32 B | 32 B |
//! | secret key | 32 B | 64 B |
//! | signature | 64 B | 7856 B |
//! | bech32 prefixes | `npub` / `nsec` | `pqnpub` / `pqnsec` |
//!
//! The signature covers the 32-byte event id under the FIPS 205 context
//! string [`QuantumKeypair::CONTEXT`]. These events do not verify under
//! NIP-01 and existing relays will reject them.

mod bech32;
mod errors;
mod keypair;
mod verify;

pub use bech32::QuantumBech32;
pub use errors::QuantumError;
pub use keypair::QuantumKeypair;
pub use verify::QuantumVerify;

/// The SLH-DSA parameter set used for every key and signature.
pub type Params = slh_dsa::Sha2_128s;
