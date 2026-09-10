# Changelog

Notable changes per crate. Versions follow Cargo's 0.x rules: a bump of the
first non-zero component is the breaking one, so `0.5.x -> 0.6.0` and
`0.8.x -> 0.9.0` are breaking releases and existing requirements do not pick
them up on their own.

## Unreleased

### Every crate: json-bourne 0.2.2 -> 0.3.0

`nostro2` 0.8.2 -> 0.9.0, `nostro2-nips` 0.6.0 -> 0.7.0,
`nostro2-signer` 0.7.0 -> 0.8.0, `nostro2-cache` 0.2.3 -> 0.2.4.

**Breaking, for `bourne` consumers only**

- `json_bourne::Error` appears in this workspace's public API, so a major
  bump of that crate is a break here too. It is the payload of
  `NostrErrors::JsonError` and `NostrRelayError::Serde`, the `FromStr::Err`
  of `NostrRelayEvent`, `NostrClientEvent` and `NostrSubscription`, and the
  error of the `*View::parse` methods. A consumer that names the type must
  move to `json-bourne` 0.3 in the same step: the 0.2 and 0.3 types are
  distinct, so `?` and pattern matches against the old one stop compiling.
  Consumers on the default `serde` backend are unaffected.
- No source change was needed in this workspace, and no behaviour here
  changed. The break is the version of the type crossing the API boundary,
  not our use of it.

**Why take it**

- bourne 0.3 fixes two unsound paths reachable from safe code: an array
  serialization fast path that trusted a downstream `MAX_SERIALIZED_LEN`
  for unchecked writes, and `JsonStr`/`JsonNum::as_str` building `&str`
  from unvalidated bytes. This workspace declares no
  `MAX_SERIALIZED_LEN` and calls neither accessor, so neither was
  reachable through our five hand-written `ToJson` impls; taking the fix
  removes the hazard from the dependency rather than relying on that.
- Inputs over ~2 GiB now return `InputTooLarge` instead of panicking
  through a const `assert!`. Relay frames are attacker-supplied, so a
  parser panic is a denial-of-service shape.
- Several derive fixes correct wrong-`Err` and invalid-output cases:
  escaped object keys rejected depending on position, `f32` fields
  silently becoming `inf`, and `to_string_pretty` emitting invalid JSON
  for renamed or `skip_if_none` fields.

**Note**

- bourne's optional `indexmap` feature is gone in 0.3. This workspace
  never enabled it, so nothing here changes.

### nostro2-relay 0.9.0 -> 0.10.0

**Breaking**

- `WsSocketError` gains an `OutgoingFrame` variant, so an exhaustive `match`
  on it no longer compiles. It reports a frame this crate could not encode,
  which is a fault on this side rather than the peer's, and so is kept
  distinct from `Protocol`. Nothing is written when it fires, so the frame
  stream stays in sync and the connection remains usable.

**Fixed**

- The upgrade response is validated whole rather than trimmed. `coyoquil`
  0.4 enforces RFC 6455 4.2.2, under which the header section must end with
  an empty line; trimming removed the terminator that validation looks for,
  so every handshake failed. The trim was always wrong and the stricter
  validator exposed it.
- The result of encoding an outgoing frame is no longer discarded.
  `Frame::encode_masked` became fallible in `coyoquil` 0.4, and dropping the
  error would have written a truncated or empty buffer to the relay.

**Changed**

- `coyoquil` 0.3 -> 0.4, which adds `ixchel` to the dependency graph.
- `quetzalcoatl` 0.14 -> 0.15. It is a drop-in for the ring types this crate
  uses; no call site changed.
- The relay's MSRV rises from 1.87 to 1.88, because both `coyoquil` 0.4 and
  `quetzalcoatl` 0.15 require it. Only this crate is affected: the other five
  reach neither dependency and keep their 1.87 floor.

## 2026-09 — security release

This release closes findings from a full audit of the workspace, concentrated
in the encryption crates. Three of the changes alter runtime behaviour without
altering any signature, so code that compiles unchanged can still behave
differently; each is called out under **Breaking** below.

Not every audit finding is fixed. NIP-46 remains a codec and event-building
layer rather than a complete remote-signer session: permissions, signer
pinning, connect-secret validation, response correlation, and replay policy
are still the consumer's responsibility.

### nostro2-nips 0.5.1 -> 0.6.0

**Breaking**

- `nip_44_decrypt` no longer decrypts legacy `0x31` payloads. The legacy tag
  covers the ciphertext but not the nonce, so an attacker who can edit a
  stored payload can change the nonce and alter the decrypted bytes while the
  tag still verifies. Migrate through `nip_44_decrypt_legacy`, which names the
  weakness, and re-encrypt the result with `nip_44_encrypt`. Use it only on
  data whose integrity is already established by other means — for example a
  payload inside a signed event whose signature you verified.
- Owner grants that never expire are refused by the default `GrantPolicy`.
  Callers relying on unbounded grants must opt in with the permissive policy,
  which states the choice at the call site.
- `preffered_relays` is deprecated in favour of `preferred_relays`. The old
  spelling still forwards to the new one and will be removed in a later
  release.
- NIP-17 rumors now carry a `p` tag for the recipient and the real send time.
  This is the wire format NIP-17 specifies; a consumer that relied on the
  previous shape, which named no conversation, reads different events now.

**Fixed**

- Replay identity is the event id's 32 bytes, not its hex spelling. An invite
  response re-spelled in uppercase verified as authentic while bypassing
  replay detection, letting a captured response reset a live session and
  reopen an already-consumed message.
- `snapshot` and `restore` persist consumed-response history, revocations, and
  grant expiries alongside ratchet state. Restoring sessions alone lost the
  record of which handshakes were spent, so a replayed response could reset a
  restored session.
- Sender-key decryption validates the version byte and bounds a payload on its
  encoded length before decoding. A ciphertext relabelled from `0x02` to `0x09`
  previously still decrypted.
- A distribution refresh keeps skipped keys reachable, so legitimate
  out-of-order messages still decrypt after a refresh.
- Invite URL fragments are parsed as JSON rather than located by substring
  search, and every field is validated as a 32-byte hex key.
- Owner attestations carry an expiry, devices can be revoked over the wire,
  and a lapsed grant closes the session it opened.
- A device must present owner authorization before it is grouped under an
  owner key.
- Ratchet counters are checked for exhaustion, fan-out is atomic, and a failed
  fan-out advances no session.
- The skipped-key store is bounded by chains as well as by keys, so stranded
  chains cannot accumulate without limit.
- Derived key material and superseded secrets are wiped rather than freed
  intact.
- `Debug` no longer renders NIP-104 secrets or NIP-46 signer payloads.
- NIP-59 validates both layers strictly: it checks both signatures, binds the
  seal and rumor authors, rejects a signed rumor and a tagged seal, and
  verifies the unsigned rumor's id.
- NIP-46 request ids widened to 128 bits.

**Added**

- The official NIP-44 vectors are vendored and run as tests, replacing three
  hand-copied cases, so the vectors have one source that can be diffed against
  upstream.
- `Nip44Payload` validates a v2 frame in one place; `decrypt_v2_payload` takes
  the validated type so the length and version checks cannot be skipped.
- `MAX_PAYLOAD_B64` bounds an untrusted payload before it is decoded.

### nostro2-relay 0.8.0 -> 0.9.0

**Breaking**

- Without a curve feature the verifier now rejects every note under the
  default `Reject` policy, where it used to admit them unchecked. A build that
  cannot verify a signature is loudly broken rather than quietly forwarding
  forgeries. Enable `k256` or `secp256k1`, or ask for `VerifyPolicy::Trust` to
  state in the type system that the connection is unverified.

**Fixed**

- Pool deduplication keys on the event id's bytes, so a relay re-spelling an
  id cannot deliver one note twice.
- A forwarder that claims a note and then fails to deliver it releases the
  claim, so another relay's copy still arrives instead of being suppressed as a
  duplicate of one that never came.

**Added**

- `NoteVerifier::has_curve` reports whether the build linked a curve, so a
  service can assert its configuration at startup.

### nostro2-signer 0.6.0 -> 0.7.0

**Breaking**

- No change to this crate's own API. The major bump reflects the `nostro2-nips`
  break reaching consumers through the trait implementations this crate
  re-exports: `keypair.nip_44_decrypt(..)` no longer accepts legacy payloads.

**Fixed**

- Secret key material is wrapped for wiping across `generate`, `from_hex`,
  `from_nsec`, `from_mnemonic`, `mnemonic`, and ECDH, rather than being left on
  the stack for the caller to worry about.

**Documentation**

- `from_mnemonic` and `mnemonic` state plainly that they encode the key as
  BIP-39 entropy and are **not** NIP-06 derivation. A 24-word NIP-06 phrase
  parses here and yields a different identity than a NIP-06 wallet would; a
  12-word phrase is rejected. A test pins this against a published NIP-06
  vector.

### nostro2 0.8.1 -> 0.8.2

**Added**

- `NostrEventId`, a canonical event identity independent of hex spelling, with
  `normalize` for callers keying a replay set or deduplication cache on an id.
- `NostrEvent::event_id`, a defaulted trait method returning that identity.

### nostro2-cache 0.2.2 -> 0.2.3

**Added**

- `Cache::remove`, releasing a claim so a caller that fails to deliver an event
  does not suppress every later copy of it.

**Changed**

- `lru` 0.12 -> 0.18.2, clearing RUSTSEC-2026-0002 and RUSTSEC-2026-0253, both
  unsoundness advisories against the older line.

### nostro2-traits

Unchanged at 0.3.1; not republished.

## Verification

For this release: the full 51-job feature matrix passes, as do the workspace
test suite and all-target clippy with warnings denied. The RustSec scan
(`cargo run -p xtask -- audit`) reports no vulnerabilities and no warnings.
Fuzz targets compile; no sustained campaign was run.
