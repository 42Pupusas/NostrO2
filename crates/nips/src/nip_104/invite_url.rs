//! The invite URL hash payload.
//!
//! An invite travels as JSON in a URL fragment. Reading it with substring
//! searches accepts things that are not the payload at all — a key name
//! appearing inside another value, or a fragment that is not JSON — and defers
//! every question about the values themselves to whichever code eventually
//! uses them. This module parses the fragment as JSON and states what the
//! fields must contain.

use super::Nip104Error;
use nostro2_traits::hex::FromHex as _;

type Result<T> = std::result::Result<T, Nip104Error>;

/// The JSON object carried in an invite URL's `#` fragment.
///
/// Field names are camelCase to match the reference implementation's
/// `getUrl` output byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "bourne",
    derive(json_bourne::FromJson, json_bourne::ToJson)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct InviteUrlPayload {
    pub inviter: String,
    #[cfg_attr(feature = "bourne", bourne(rename = "ephemeralKey"))]
    #[cfg_attr(feature = "serde", serde(rename = "ephemeralKey"))]
    pub ephemeral_key: Option<String>,
    /// The reference's older name for [`Self::ephemeral_key`], still accepted.
    #[cfg_attr(feature = "bourne", bourne(rename = "inviterEphemeralPublicKey"))]
    #[cfg_attr(feature = "serde", serde(rename = "inviterEphemeralPublicKey"))]
    pub inviter_ephemeral_public_key: Option<String>,
    #[cfg_attr(feature = "bourne", bourne(rename = "sharedSecret"))]
    #[cfg_attr(feature = "serde", serde(rename = "sharedSecret"))]
    pub shared_secret: String,
}

impl InviteUrlPayload {
    /// Length of the hex encoding of a 32-byte key or secret.
    const HEX_32_LEN: usize = 64;

    /// Parse and validate a decoded fragment.
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if the fragment is not a JSON object with
    /// the required fields, or if a field is not a 32-byte hex value.
    pub fn parse(decoded: &str) -> Result<Self> {
        let payload: Self = crate::json::NipJson::parse_str(decoded)
            .map_err(|e| Nip104Error::InvalidInvite(format!("invite hash is not JSON: {e}")))?;
        payload.validate()?;
        Ok(payload)
    }

    /// The ephemeral key under whichever of the two field names carried it.
    ///
    /// # Errors
    /// [`Nip104Error::InvalidInvite`] if neither field is present.
    pub fn ephemeral(&self) -> Result<&str> {
        self.ephemeral_key
            .as_deref()
            .or(self.inviter_ephemeral_public_key.as_deref())
            .ok_or_else(|| Nip104Error::InvalidInvite("missing ephemeralKey".into()))
    }

    /// Reject a payload whose fields cannot be the keys they claim to be.
    ///
    /// The inviter pubkey, the ephemeral pubkey and the shared secret are each
    /// 32 bytes. Checking that here means a malformed invite is refused where
    /// it is read, rather than surfacing later as an opaque failure.
    fn validate(&self) -> Result<()> {
        Self::require_hex_32(&self.inviter, "inviter")?;
        Self::require_hex_32(self.ephemeral()?, "ephemeralKey")?;
        Self::require_hex_32(&self.shared_secret, "sharedSecret")
    }

    /// # Errors
    /// [`Nip104Error::InvalidInvite`] naming `field` if `value` is not 64 hex
    /// characters.
    fn require_hex_32(value: &str, field: &str) -> Result<()> {
        if value.len() != Self::HEX_32_LEN {
            return Err(Nip104Error::InvalidInvite(format!(
                "{field} must be {} hex characters, got {}",
                Self::HEX_32_LEN,
                value.len()
            )));
        }
        value
            .decode_hex()
            .map(|_| ())
            .map_err(|e| Nip104Error::InvalidInvite(format!("{field} is not hex: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "4f6ddf3e79731d1b7039e28feb394e41e9117c93e383d31e8b88719095c6b17d";
    const SECRET: &str = "aa11bb22cc33dd44ee55ff6600778899aabbccddeeff00112233445566778899";

    fn json(inviter: &str, ephemeral_field: &str, shared: &str) -> String {
        format!(
            r#"{{"inviter":"{inviter}","{ephemeral_field}":"{KEY}","sharedSecret":"{shared}"}}"#
        )
    }

    #[test]
    fn a_well_formed_payload_parses_under_either_ephemeral_name() {
        let current = InviteUrlPayload::parse(&json(KEY, "ephemeralKey", SECRET)).unwrap();
        assert_eq!(current.ephemeral().unwrap(), KEY);
        assert_eq!(current.inviter, KEY);
        assert_eq!(current.shared_secret, SECRET);

        let legacy =
            InviteUrlPayload::parse(&json(KEY, "inviterEphemeralPublicKey", SECRET)).unwrap();
        assert_eq!(legacy.ephemeral().unwrap(), KEY);
    }

    /// Substring parsing accepted a fragment that was not JSON at all, as long
    /// as the key names appeared somewhere in it.
    #[test]
    fn a_fragment_that_is_not_json_is_refused() {
        let not_json = format!(r#"inviter"{KEY}" sharedSecret"{SECRET}" ephemeralKey"{KEY}""#);
        assert!(InviteUrlPayload::parse(&not_json).is_err());
        assert!(InviteUrlPayload::parse("").is_err());
        assert!(InviteUrlPayload::parse("[]").is_err());
    }

    #[test]
    fn a_payload_missing_a_required_field_is_refused() {
        let no_secret = format!(r#"{{"inviter":"{KEY}","ephemeralKey":"{KEY}"}}"#);
        assert!(InviteUrlPayload::parse(&no_secret).is_err());

        let no_ephemeral = format!(r#"{{"inviter":"{KEY}","sharedSecret":"{SECRET}"}}"#);
        let err = InviteUrlPayload::parse(&no_ephemeral).unwrap_err();
        assert!(format!("{err}").contains("ephemeralKey"), "got {err}");
    }

    /// A field that cannot be a 32-byte key is refused where it is read,
    /// rather than deferred to whatever later tries to use it.
    #[test]
    fn a_field_that_is_not_a_32_byte_hex_key_is_refused() {
        for (inviter, ephemeral, shared) in [
            ("ab", KEY, SECRET),
            (KEY, KEY, "not-a-secret"),
            (KEY, KEY, &"z".repeat(64)),
        ] {
            let body = format!(
                r#"{{"inviter":"{inviter}","ephemeralKey":"{ephemeral}","sharedSecret":"{shared}"}}"#
            );
            assert!(
                InviteUrlPayload::parse(&body).is_err(),
                "accepted a malformed key: {body}"
            );
        }
    }

    /// Fields are read by name, not by position. The substring parser walked
    /// forward from each key it found, so it was sensitive to where a field
    /// sat; a JSON object's members are unordered.
    ///
    /// Unknown extra fields are deliberately not exercised here: the two JSON
    /// backends disagree about them (`bourne` rejects, `serde` ignores), and
    /// that divergence predates this type.
    #[test]
    fn fields_are_read_by_name_not_by_position() {
        let reversed = format!(
            r#"{{"sharedSecret":"{SECRET}","ephemeralKey":"{KEY}","inviter":"{KEY}"}}"#
        );
        let parsed = InviteUrlPayload::parse(&reversed).unwrap();
        assert_eq!(parsed.shared_secret, SECRET);
        assert_eq!(parsed.inviter, KEY);
        assert_eq!(parsed.ephemeral().unwrap(), KEY);
    }
}
