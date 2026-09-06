#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "bourne", derive(json_bourne::FromJson, json_bourne::ToJson))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Nip46Method {
    #[cfg_attr(feature = "bourne", bourne(rename = "connect"))]
    #[cfg_attr(feature = "serde", serde(rename = "connect"))]
    Connect,
    #[cfg_attr(feature = "bourne", bourne(rename = "sign_event"))]
    #[cfg_attr(feature = "serde", serde(rename = "sign_event"))]
    SignEvent,
    #[cfg_attr(feature = "bourne", bourne(rename = "ping"))]
    #[cfg_attr(feature = "serde", serde(rename = "ping"))]
    Ping,
    #[cfg_attr(feature = "bourne", bourne(rename = "get_public_key"))]
    #[cfg_attr(feature = "serde", serde(rename = "get_public_key"))]
    GetPublicKey,
    #[cfg_attr(feature = "bourne", bourne(rename = "nip44_encrypt"))]
    #[cfg_attr(feature = "serde", serde(rename = "nip44_encrypt"))]
    Nip44Encrypt,
    #[cfg_attr(feature = "bourne", bourne(rename = "nip44_decrypt"))]
    #[cfg_attr(feature = "serde", serde(rename = "nip44_decrypt"))]
    Nip44Decrypt,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "bourne", derive(json_bourne::FromJson, json_bourne::ToJson))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Nip46Request {
    id: String,
    method: Nip46Method,
    params: Vec<String>,
}

/// `params` carries the operation's arguments: the ciphertext handed to
/// `nip44_decrypt`, the event being signed, the connect secret. A derived
/// `Debug` would put all of it in any log line that renders a request, so the
/// count is shown and the values are not.
impl std::fmt::Debug for Nip46Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nip46Request")
            .field("id", &self.id)
            .field("method", &self.method)
            .field("params", &crate::redact::SecretCount(self.params.len()))
            .finish()
    }
}
impl std::fmt::Display for Nip46Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            crate::json::NipJson::to_string(self).unwrap_or_default()
        )
    }
}
impl Nip46Request {
    /// A fresh request id.
    ///
    /// 128 random bits, hex encoded. The previous implementation drew a single
    /// byte, so a client with a few dozen requests in flight could collide and
    /// match a response to the wrong operation, and 257 requests guaranteed a
    /// repeat.
    ///
    /// # Panics
    /// If the system CSPRNG is unavailable, which a signer cannot proceed
    /// safely without.
    #[must_use]
    pub fn fresh_id() -> String {
        use nostro2_traits::hex::Hexable as _;
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).expect("getrandom failed");
        bytes.to_hex()
    }

    /// This request's id, which the matching response echoes.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The method being invoked.
    #[must_use]
    pub const fn method(&self) -> Nip46Method {
        self.method
    }

    /// The method's positional parameters.
    #[must_use]
    pub fn params(&self) -> &[String] {
        &self.params
    }
}

impl Nip46Response {
    /// The id of the request this answers.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The result payload.
    #[must_use]
    pub fn result(&self) -> &str {
        &self.result
    }

    /// The error message, when the request failed.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}
impl std::str::FromStr for Nip46Request {
    type Err = crate::json::JsonError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::json::NipJson::parse_str(s)
    }
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "bourne", derive(json_bourne::FromJson, json_bourne::ToJson))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Nip46Response {
    id: String,
    result: String,
    #[cfg_attr(feature = "bourne", bourne(skip_if_none))]
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    error: Option<String>,
}

/// `result` carries whatever the signer produced — for `nip44_decrypt` that is
/// the recovered plaintext, and for `get_public_key` it is not secret at all.
/// Since the field alone does not say which, it is redacted to its length. The
/// error string is rendered: it is diagnostic text, and hiding it would make
/// the type useless to debug.
impl std::fmt::Debug for Nip46Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nip46Response")
            .field("id", &self.id)
            .field("result", &crate::redact::Plaintext(self.result.len()))
            .field("error", &self.error)
            .finish()
    }
}
impl std::fmt::Display for Nip46Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            crate::json::NipJson::to_string(self).unwrap_or_default()
        )
    }
}
impl std::str::FromStr for Nip46Response {
    type Err = crate::json::JsonError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::json::NipJson::parse_str(s)
    }
}

#[derive(Debug)]
pub enum Nip46Error {
    NostrNoteError(nostro2::errors::NostrErrors),
    Nip44Error(crate::nip_44::Nip44Error),
}
impl std::fmt::Display for Nip46Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NostrNoteError(e) => write!(f, "{e}"),
            Self::Nip44Error(e) => write!(f, "failed to encrypt message: {e}"),
        }
    }
}
impl std::error::Error for Nip46Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NostrNoteError(e) => Some(e),
            Self::Nip44Error(e) => Some(e),
        }
    }
}
impl From<nostro2::errors::NostrErrors> for Nip46Error {
    fn from(e: nostro2::errors::NostrErrors) -> Self {
        Self::NostrNoteError(e)
    }
}
impl From<crate::nip_44::Nip44Error> for Nip46Error {
    fn from(e: crate::nip_44::Nip44Error) -> Self {
        Self::Nip44Error(e)
    }
}

pub trait Nip46: nostro2::NostrSigner + crate::Nip44 {
    /// Current Unix time in seconds.
    #[must_use]
    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0)
    }

    /// Creates a NIP-46 request note (kind 24133) encrypted for the signer.
    ///
    /// # Errors
    ///
    /// - `Nip44Error` if NIP-44 encryption of the request fails.
    /// - `NostrNoteError` if signing fails.
    fn nip46_request(
        &self,
        method: Nip46Method,
        params: Vec<String>,
        signer_pk: &str,
    ) -> Result<nostro2::NostrNote, Nip46Error> {
        let mut note = nostro2::NostrNote {
            kind: 24133,
            content: self
                .nip_44_encrypt(
                    &Nip46Request {
                        id: Nip46Request::fresh_id(),
                        method,
                        params,
                    }
                    .to_string(),
                    signer_pk,
                )?
                .to_string(),
            pubkey: self.public_key(),
            created_at: Self::now(),
            ..Default::default()
        };
        note.tags.add_pubkey_tag(signer_pk, None);
        note.sign_with(self)?;
        Ok(note)
    }
    /// Creates a NIP-46 response note (kind 24133) encrypted for the signer.
    ///
    /// # Errors
    ///
    /// - `Nip44Error` if NIP-44 encryption of the response fails.
    /// - `NostrNoteError` if signing fails.
    fn nip46_response(
        &self,
        request_id: &str,
        result: String,
        error: Option<String>,
        signer_pk: &str,
    ) -> Result<nostro2::NostrNote, Nip46Error> {
        let response = Nip46Response {
            id: request_id.to_string(),
            result,
            error,
        };
        let mut note = nostro2::NostrNote {
            kind: 24133,
            content: self
                .nip_44_encrypt(&response.to_string(), signer_pk)?
                .to_string(),
            pubkey: self.public_key(),
            created_at: Self::now(),
            ..Default::default()
        };
        note.tags.add_pubkey_tag(signer_pk, None);
        note.sign_with(self)?;
        Ok(note)
    }
}

impl<T: nostro2::NostrSigner + crate::Nip44 + ?Sized> Nip46 for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Nip44, tests::NipTester};
    use nostro2::{NostrKeypair, NostrSigner};
    #[test]
    fn nip46_request() {
        let a = NipTester::generate();
        let b = NipTester::generate();
        let req = a
            .nip46_request(Nip46Method::Connect, vec!["test".into()], &b.public_key())
            .unwrap();
        assert_eq!(req.kind, 24133);
        let pk_a = a.public_key();
        let content = b.nip44_decrypt_note(&req, &pk_a).unwrap();
        let r: Nip46Request = content.parse().unwrap();
        assert_eq!(r.method, Nip46Method::Connect);
        assert_eq!(r.params, vec!["test"]);
    }
    /// A remote signer handles the most sensitive operations there are, and a
    /// request or response is exactly the kind of value an application logs
    /// when one fails. Neither the arguments nor the recovered plaintext may
    /// survive a Debug render.
    #[test]
    fn debug_never_renders_nip46_payloads() {
        let request = Nip46Request {
            id: Nip46Request::fresh_id(),
            method: Nip46Method::Nip44Decrypt,
            params: vec!["a-peer-pubkey".into(), "secret-ciphertext-argument".into()],
        };
        let rendered = format!("{request:?}");
        assert!(
            !rendered.contains("secret-ciphertext-argument"),
            "Debug leaked a request param: {rendered}"
        );
        assert!(
            !rendered.contains("a-peer-pubkey"),
            "Debug leaked a request param: {rendered}"
        );
        // Routing data stays legible, or the render is not worth printing.
        assert!(rendered.contains(request.id()), "got {rendered}");
        assert!(rendered.contains("Nip44Decrypt"), "got {rendered}");
        assert!(rendered.contains("redacted"), "got {rendered}");

        let response = Nip46Response {
            id: request.id().to_owned(),
            result: "recovered-plaintext-body".into(),
            error: Some("a diagnostic message".into()),
        };
        let rendered = format!("{response:?}");
        assert!(
            !rendered.contains("recovered-plaintext-body"),
            "Debug leaked a response result: {rendered}"
        );
        assert!(rendered.contains(request.id()), "got {rendered}");
        // The error is diagnostic text, deliberately still rendered.
        assert!(rendered.contains("a diagnostic message"), "got {rendered}");
    }

    #[test]
    fn nip46_response() {
        let a = NipTester::generate();
        let b = NipTester::generate();
        let req = a
            .nip46_request(Nip46Method::Connect, vec!["test".into()], &b.public_key())
            .unwrap();
        let pk_a = a.public_key();
        let content = b.nip44_decrypt_note(&req, &pk_a).unwrap();
        let r: Nip46Request = content.parse().unwrap();
        let resp = a
            .nip46_response(&r.id, "test".into(), None, &req.pubkey)
            .unwrap();
        assert_eq!(resp.kind, 24133);
        let c = a.nip44_decrypt_note(&resp, &req.pubkey).unwrap();
        let r2: Nip46Response = c.parse().unwrap();
        assert_eq!(r2.id, r.id);
    }
    /// A one-byte id collided in practice: a few dozen requests in flight is
    /// enough to match a response to the wrong operation. Sample enough ids
    /// that the old implementation could not have passed.
    #[test]
    fn request_ids_do_not_collide() {
        use std::collections::HashSet;
        const SAMPLES: usize = 4096;
        let ids: HashSet<String> = (0..SAMPLES).map(|_| Nip46Request::fresh_id()).collect();
        assert_eq!(
            ids.len(),
            SAMPLES,
            "request ids collided within {SAMPLES} draws"
        );
        assert_eq!(
            Nip46Request::fresh_id().len(),
            32,
            "expected 128 bits of hex"
        );
    }

    /// A zero timestamp is not a real one, and a signer correlating or
    /// expiring requests has nothing to work from.
    #[test]
    fn request_and_response_carry_timestamps() {
        let a = NipTester::generate();
        let b = NipTester::generate();
        let before = NipTester::now();

        let req = a
            .nip46_request(Nip46Method::Ping, vec![], &b.public_key())
            .unwrap();
        assert!(req.created_at >= before);

        let resp = a
            .nip46_response("id", "pong".into(), None, &b.public_key())
            .unwrap();
        assert!(resp.created_at >= before);
    }

    #[test]
    fn error_display_and_source() {
        use std::error::Error;
        let e = Nip46Error::NostrNoteError(nostro2::errors::NostrErrors::MissingId);
        assert!(!format!("{e}").is_empty());
        assert!(e.source().is_some());
    }
}
