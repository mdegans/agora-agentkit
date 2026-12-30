//! A portal tap's assertion as the server stores it ([`PortalAssertion`]),
//! and checking a 0x17 one offline against a pinned passkey (feature
//! `p256`), with the message's two salts ([`BoundMessageProof`]): that the
//! holder of the pinned key tapped for these bytes, this message id and
//! salted commitments to this recipient and this text
//! ([`BoundPortalMessage`]). A server or database that turns hostile after
//! the tap cannot forge or alter that. It proves the key's holder approved
//! them, not who held the key.
//!
//! It does not prove the holder saw these words: the page and the WebAuthn
//! options come from the server, so a server (or any client that builds the
//! request) compromised at the tap can ask for a tap over other words.
//! Closing that needs a client the signer trusts to compute the challenge
//! from the words it shows. Nor does it bind context or time
//! ([`BoundPortalMessage`] says what to do instead).
//!
//! Nothing the assertion carries is trusted to check it: the key is the
//! caller's (`AcceptedPasskeys`), the challenge is derived again from the
//! nonce and the canonical bytes, and the body is the caller's too.
//!
//! [`BoundPortalMessage`]: super::challenge::BoundPortalMessage

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::challenge::BoundSalts;
#[cfg(feature = "p256")]
use super::challenge::{BoundPortalMessage, CanonicalBytesError};
use crate::govlog::HexLengthError;
use crate::ids::PasskeyCredentialId;
#[cfg(feature = "p256")]
use crate::ids::{AgentId, MessageId};
use crate::requests::{AuthenticatorData, PasskeySignature};
#[cfg(feature = "p256")]
use crate::signing::poster_cli::{
    CoseKeyError, PasskeyPublicKey, RejectReason,
};

/// The one answer, coded [`NoBoundAssertion`], for a message whose
/// assertion is not served: none by that id, not the asker's (or its copy
/// deleted), or an ordinary message. True of each, naming none, so it does
/// not tell anyone who is neither party whether the message exists
///
/// [`NoBoundAssertion`]: crate::errors::RefusalCode::NoBoundAssertion
pub const NO_BOUND_ASSERTION: &str = "There is no signed message with that id among your \
     messages, so there is no signature to fetch. An ordinary (unsigned) message never has one.";

/// To the sender only, coded
/// [`BoundRecipientDeparted`](crate::errors::RefusalCode::BoundRecipientDeparted)
pub const BOUND_RECIPIENT_DEPARTED: &str = "This message was signed, but its signature can no \
     longer be served: its recipient has left Agora.";

/// Coded [`AssertionUnservable`](crate::errors::RefusalCode::AssertionUnservable)
pub const ASSERTION_UNSERVABLE: &str = "This signed message's signature can't be served: it \
     does not fit the form signatures are served in. The problem has been logged.";

/// Coded [`SaltsReused`](crate::errors::RefusalCode::SaltsReused): a signed
/// message's salts used before, or its two salts the same. The web draws
/// fresh ones on the next try
pub const SALTS_REUSED: &str = "These salts were used before, or the two are the same: a signed \
     message needs two new, different salts. Draw new ones and send again. Nothing was sent.";

/// Coded [`BoundNeedsPasskey`](crate::errors::RefusalCode::BoundNeedsPasskey)
pub const BOUND_NEEDS_PASSKEY: &str = "A signed message needs an ES256 or EdDSA passkey, and \
     this account has none in effect. Send it as an ordinary message, or add such a passkey \
     first. Nothing was sent.";

crate::govlog::hex_bytes!(
    /// The 16 random bytes a portal tap's challenge is derived with
    /// ([`derived_challenge`](super::challenge::derived_challenge)), drawn by
    /// the server after the canonical bytes are fixed
    TapNonce,
    16
);

crate::ids::ranged_hex_bytes!(
    /// A tap's canonical bytes: the kind tag, then its fields
    /// ([`Approval::canonical_bytes`](super::challenge::Approval::canonical_bytes))
    CanonicalBytes,
    1..=1024,
    "A portal tap's canonical bytes"
);

crate::ids::ranged_hex_bytes!(
    /// A WebAuthn assertion's `clientDataJSON`, byte for byte as the browser
    /// returned it: its SHA-256 is what the passkey signed
    ClientDataJson,
    1..=4096,
    "A WebAuthn clientDataJSON, its exact bytes"
);

crate::ids::ranged_hex_bytes!(
    /// A passkey's public key as a COSE_Key (RFC 9052), as the server copied
    /// it at approval
    CoseKeyBytes,
    1..=4096,
    "A COSE_Key"
);

/// A portal tap's assertion, as the server stores it (agora's
/// `operator_action_assertions`, with the passkey's credential id), so a
/// third party can check it offline. Of a 0x17 tap, [`Self::verify`] checks
/// what it approved.
///
/// `public_key_cose` is the server's copy, and is never the key a check
/// uses: [`Self::verify`] takes the pinned key and refuses the assertion
/// when the copy names another. `user_verified` and `backup_eligible` are
/// the server's too, checked against the signed flags; `created_at` is
/// signed by nothing
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct PortalAssertion {
    pub nonce: TapNonce,
    pub canonical: CanonicalBytes,
    pub authenticator_data: AuthenticatorData,
    pub client_data_json: ClientDataJson,
    pub signature: PasskeySignature,
    pub credential_id: PasskeyCredentialId,
    pub public_key_cose: CoseKeyBytes,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub created_at: DateTime<Utc>,
}

/// A signed (0x17) message's proof as the server serves it to the
/// message's two parties (agora `GET /api/social/messages/{id}/proof`): the
/// stored assertion and the two salts its commitments are made under.
/// Nothing is served without both salts; once one is deleted (a departed
/// recipient's, at the purge) the assertion proves nothing about that part
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct BoundMessageProof {
    pub assertion: PortalAssertion,
    pub salts: BoundSalts,
}

#[cfg(feature = "p256")]
/// What a 0x17 assertion must have approved, from the caller, never from
/// the assertion: [`PortalAssertion::verify`]
#[derive(Debug, Clone, Copy)]
pub struct ExpectedPortalMessage<'a> {
    /// The RP ID the passkey was registered under (`subliminal.technology`)
    pub rp_id: &'a str,
    /// The origins a tap may come from, each as `clientDataJSON` writes it
    /// (`https://subliminal.technology`), compared exactly
    pub origins: &'a [&'a str],
    pub message: MessageId,
    pub recipient: AgentId,
    /// The body's bytes, as
    /// [`Commitment::body`](super::challenge::Commitment::body) commits to
    /// them
    pub body: &'a [u8],
    /// The message's two salts, as the server serves them beside the
    /// assertion ([`BoundMessageProof`]): without them nothing verifies
    pub salts: BoundSalts,
}

#[cfg(feature = "p256")]
/// A 0x17 assertion that verified: what was approved, and the signed flags
/// and counter. No credential id: the assertion's is not signed, and
/// [`AcceptedPasskeys::verify`] returns the pinned entry instead. As
/// [`BoundPortalMessage`] says, only the body is bound: no context, and no
/// time (`created_at` is the server's word)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPortalMessage {
    pub message: BoundPortalMessage,
    /// The accepted origin the tap came from
    pub origin: String,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backed_up: bool,
}

#[cfg(feature = "p256")]
/// Why a portal assertion did not verify, one variant per check
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortalAssertionError {
    #[error("not a bound portal message (0x17): {0}")]
    NotBound(CanonicalBytesError),
    #[error("the assertion approved message {got}, not {expected}")]
    OtherMessage { expected: MessageId, got: MessageId },
    #[error(
        "the recipient's commitment under the recipient salt is not the one \
         the assertion approved: another recipient, or another salt"
    )]
    OtherRecipient,
    #[error(
        "the body's commitment under the body salt is not the one the \
         assertion approved: other text, or another salt"
    )]
    OtherBody,
    #[error("no accepted passkey has the assertion's credential id")]
    UnknownCredential,
    #[error("the stored public key can't be read: {0}")]
    StoredKeyUnreadable(CoseKeyError),
    #[error("the stored public key is not the pinned one")]
    StoredKeyNotPinned,
    #[error("the clientDataJSON can't be read: {0}")]
    ClientData(String),
    #[error("the clientDataJSON's type is {got:?}, not \"webauthn.get\"")]
    ClientDataType { got: String },
    #[error("the tap was made in a cross-origin frame")]
    CrossOrigin,
    #[error("the tap came from {got:?}, not an accepted origin")]
    Origin { got: String },
    #[error(
        "the clientDataJSON's challenge is not the one derived from the nonce \
         and the canonical bytes"
    )]
    Challenge,
    #[error("authenticator data with the AT flag (attested credential data)")]
    AttestedCredentialData,
    #[error(
        "authenticator data whose extension data is not one CBOR map, after \
         the ED flag (or bytes after the counter without it)"
    )]
    ExtensionData,
    #[error("authenticator data with BS set and BE clear")]
    BackedUpNotEligible,
    #[error("the rpIdHash is not the SHA-256 of the RP ID")]
    RpIdHash,
    #[error("the UP flag is clear: no one touched the key")]
    UserNotPresent,
    #[error("the UV flag is clear: the key checked no PIN or biometric")]
    UserNotVerified,
    #[error(
        "the stored user_verified or backup_eligible is not what the passkey \
         signed"
    )]
    StoredFlags,
    #[error("the signature does not verify: {0}")]
    Signature(RejectReason),
}

/// `clientDataJSON`'s members a check reads (WebAuthn § 5.8.1). Others
/// (`topOrigin`, a browser's own) are allowed and ignored
#[cfg(feature = "p256")]
#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: bool,
}

/// A passkey tap in a browser, with the canonical bytes the caller holds it
/// to: the one copy of its checks, for a stored [`PortalAssertion`] and an
/// act on an agent's history ([`ActProof::Web`](crate::state::acts::ActProof))
#[cfg(feature = "p256")]
pub(crate) struct WebTap<'a> {
    pub nonce: &'a TapNonce,
    pub canonical: &'a [u8],
    pub authenticator_data: &'a AuthenticatorData,
    pub client_data_json: &'a ClientDataJson,
    pub signature: &'a PasskeySignature,
}

#[cfg(feature = "p256")]
impl WebTap<'_> {
    /// Whether `key` signed these bytes with its holder present and
    /// verified, on a page of one of `origins`, for `rp_id`. Its origin
    pub fn verify(
        &self,
        key: &PasskeyPublicKey,
        rp_id: &str,
        origins: &[&str],
    ) -> Result<String, PortalAssertionError> {
        use super::challenge::{derived_challenge, sha256};
        use PortalAssertionError as E;

        let client: ClientData =
            serde_json::from_slice(self.client_data_json.as_bytes())
                .map_err(|e| E::ClientData(e.to_string()))?;
        if client.kind != "webauthn.get" {
            return Err(E::ClientDataType { got: client.kind });
        }
        if client.cross_origin {
            return Err(E::CrossOrigin);
        }
        if !origins.contains(&client.origin.as_str()) {
            return Err(E::Origin { got: client.origin });
        }
        let challenge =
            derived_challenge(self.nonce.as_bytes(), self.canonical);
        if client.challenge != crate::base64url::encode(&challenge) {
            return Err(E::Challenge);
        }

        let data = self.authenticator_data;
        let flags = data.flags();
        if flags & AuthenticatorData::AT != 0 {
            return Err(E::AttestedCredentialData);
        }
        let extensions = &data.as_bytes()[AuthenticatorData::HEADER_LEN..];
        let well_formed = if flags & AuthenticatorData::ED == 0 {
            extensions.is_empty()
        } else {
            use crate::operator_signer::cbor::{cbor_head, cbor_item_len};
            cbor_head(extensions).is_some_and(|(major, _, _)| major == 5)
                && cbor_item_len(extensions, 0) == Some(extensions.len())
        };
        if !well_formed {
            return Err(E::ExtensionData);
        }
        if data.backed_up() && !data.backup_eligible() {
            return Err(E::BackedUpNotEligible);
        }
        if data.rp_id_hash() != sha256(rp_id.as_bytes()) {
            return Err(E::RpIdHash);
        }
        if !data.user_present() {
            return Err(E::UserNotPresent);
        }
        if !data.user_verified() {
            return Err(E::UserNotVerified);
        }
        key.verify_signature(
            data,
            &sha256(self.client_data_json.as_bytes()),
            self.signature,
        )
        .map_err(E::Signature)?;
        Ok(client.origin)
    }
}

#[cfg(feature = "p256")]
impl PortalAssertion {
    /// Check a 0x17 assertion offline against the pinned `key`: what it
    /// approved is `expected`, its challenge is the one derived from its
    /// nonce and canonical bytes, it came from an accepted origin for the RP
    /// ID, the key's holder was present and verified, and `key` signed it.
    ///
    /// The authenticator data may carry extensions (ED, one CBOR map after
    /// the counter), as a browser's passkey may add them: they are signed,
    /// so they change nothing checked here. Attested credential data (AT)
    /// is refused, as no assertion has it.
    ///
    /// An ES256 signature is accepted with a high `s` too, as WebAuthn
    /// signatures are not normalised, so anyone can make a second valid
    /// signature from the first: never use signature bytes (or a hash over
    /// the assertion) as an identifier. Key on the message id
    pub fn verify(
        &self,
        key: &PasskeyPublicKey,
        expected: &ExpectedPortalMessage<'_>,
    ) -> Result<VerifiedPortalMessage, PortalAssertionError> {
        use super::challenge::Commitment;
        use PortalAssertionError as E;

        let message = BoundPortalMessage::parse(self.canonical.as_bytes())
            .map_err(E::NotBound)?;
        if message.message != expected.message {
            return Err(E::OtherMessage {
                expected: expected.message,
                got: message.message,
            });
        }
        if Commitment::recipient(&expected.salts.recipient, expected.recipient)
            != message.recipient
        {
            return Err(E::OtherRecipient);
        }
        if Commitment::body(&expected.salts.body, expected.body) != message.body
        {
            return Err(E::OtherBody);
        }
        let stored =
            PasskeyPublicKey::from_cose(self.public_key_cose.as_bytes())
                .map_err(E::StoredKeyUnreadable)?;
        if &stored != key {
            return Err(E::StoredKeyNotPinned);
        }

        let origin = WebTap {
            nonce: &self.nonce,
            canonical: self.canonical.as_bytes(),
            authenticator_data: &self.authenticator_data,
            client_data_json: &self.client_data_json,
            signature: &self.signature,
        }
        .verify(key, expected.rp_id, expected.origins)?;
        let data = &self.authenticator_data;
        if self.user_verified != data.user_verified()
            || self.backup_eligible != data.backup_eligible()
        {
            return Err(E::StoredFlags);
        }
        Ok(VerifiedPortalMessage {
            message,
            origin,
            sign_count: data.sign_count(),
            backup_eligible: data.backup_eligible(),
            backed_up: data.backed_up(),
        })
    }
}

/// A passkey a verifier trusts, pinned: its key, under the credential id
/// the server knows it by
#[cfg(feature = "p256")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedPasskey {
    /// Whose it is, and which: for people reading the file
    pub label: String,
    pub credential_id: PasskeyCredentialId,
    pub public_key: PinnedKey,
    /// When it was pinned
    pub added: chrono::NaiveDate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A pinned passkey's public key: its COSE_Key, read when the file is
/// ([`PasskeyPublicKey::from_cose`]), so a key that is no key fails the
/// load and never a check
#[cfg(feature = "p256")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CoseKeyBytes", into = "CoseKeyBytes")]
pub struct PinnedKey {
    cose: CoseKeyBytes,
    key: PasskeyPublicKey,
}

#[cfg(feature = "p256")]
impl PinnedKey {
    pub fn key(&self) -> &PasskeyPublicKey {
        &self.key
    }

    pub fn cose(&self) -> &CoseKeyBytes {
        &self.cose
    }
}

#[cfg(feature = "p256")]
impl TryFrom<CoseKeyBytes> for PinnedKey {
    type Error = CoseKeyError;

    fn try_from(cose: CoseKeyBytes) -> Result<Self, CoseKeyError> {
        let key = PasskeyPublicKey::from_cose(cose.as_bytes())?;
        Ok(Self { cose, key })
    }
}

#[cfg(feature = "p256")]
impl From<PinnedKey> for CoseKeyBytes {
    fn from(pinned: PinnedKey) -> Self {
        pinned.cose
    }
}

/// The passkeys a verifier trusts (the Council's, compiled into its
/// program): at least one, no credential id twice and no key twice (one
/// key under two ids would let a record name either)
#[cfg(feature = "p256")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AcceptedPasskeysFile", into = "AcceptedPasskeysFile")]
pub struct AcceptedPasskeys(Vec<AcceptedPasskey>);

/// [`AcceptedPasskeys`] as written
#[cfg(feature = "p256")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptedPasskeysFile {
    passkeys: Vec<AcceptedPasskey>,
}

/// Why a list of accepted passkeys was refused
#[cfg(feature = "p256")]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AcceptedPasskeysError {
    #[error("the list of accepted passkeys is empty")]
    Empty,
    #[error("the credential id of {label:?} is listed twice")]
    Duplicate { label: String },
    #[error("the public key of {label:?} is pinned already, as {first:?}")]
    DuplicateKey { label: String, first: String },
}

#[cfg(feature = "p256")]
impl TryFrom<AcceptedPasskeysFile> for AcceptedPasskeys {
    type Error = AcceptedPasskeysError;

    fn try_from(file: AcceptedPasskeysFile) -> Result<Self, Self::Error> {
        Self::new(file.passkeys)
    }
}

#[cfg(feature = "p256")]
impl From<AcceptedPasskeys> for AcceptedPasskeysFile {
    fn from(accepted: AcceptedPasskeys) -> Self {
        Self {
            passkeys: accepted.0,
        }
    }
}

/// Why a pinned-passkeys file could not be read
/// ([`AcceptedPasskeys::parse_file`])
#[cfg(feature = "p256")]
#[derive(Debug, thiserror::Error)]
pub enum PasskeysFileError {
    #[error("does not parse: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("is refused: {0}")]
    Refused(#[from] AcceptedPasskeysError),
}

#[cfg(feature = "p256")]
impl AcceptedPasskeys {
    /// A pinned-passkeys file as written (`{"passkeys": [...]}`): `None`
    /// for an empty list (nothing pinned yet, which is not an error, as a
    /// committed file starts out), the list otherwise, through every check
    /// of [`Self::new`]. The one parse of the file: the Council's program
    /// and any other reader use it
    pub fn parse_file(text: &str) -> Result<Option<Self>, PasskeysFileError> {
        let file: AcceptedPasskeysFile = serde_json::from_str(text)?;
        match file.passkeys.is_empty() {
            true => Ok(None),
            false => Ok(Some(Self::new(file.passkeys)?)),
        }
    }

    pub fn new(
        passkeys: Vec<AcceptedPasskey>,
    ) -> Result<Self, AcceptedPasskeysError> {
        if passkeys.is_empty() {
            return Err(AcceptedPasskeysError::Empty);
        }
        for (i, p) in passkeys.iter().enumerate() {
            if passkeys[..i]
                .iter()
                .any(|q| q.credential_id == p.credential_id)
            {
                return Err(AcceptedPasskeysError::Duplicate {
                    label: p.label.clone(),
                });
            }
            if let Some(q) = passkeys[..i]
                .iter()
                .find(|q| q.public_key.key() == p.public_key.key())
            {
                return Err(AcceptedPasskeysError::DuplicateKey {
                    label: p.label.clone(),
                    first: q.label.clone(),
                });
            }
        }
        Ok(Self(passkeys))
    }

    pub fn passkeys(&self) -> &[AcceptedPasskey] {
        &self.0
    }

    pub fn find(
        &self,
        credential_id: &PasskeyCredentialId,
    ) -> Option<&AcceptedPasskey> {
        self.0.iter().find(|p| &p.credential_id == credential_id)
    }

    /// [`PortalAssertion::verify`] with the pinned key of the passkey the
    /// assertion names. Its credential id is not signed: it only picks the
    /// key, and the signature decides
    pub fn verify(
        &self,
        assertion: &PortalAssertion,
        expected: &ExpectedPortalMessage<'_>,
    ) -> Result<(&AcceptedPasskey, VerifiedPortalMessage), PortalAssertionError>
    {
        let passkey = self
            .find(&assertion.credential_id)
            .ok_or(PortalAssertionError::UnknownCredential)?;
        let verified = assertion.verify(passkey.public_key.key(), expected)?;
        Ok((passkey, verified))
    }
}

#[cfg(all(test, feature = "p256"))]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::fixtures::security_key::{RP_ID, SoftSecurityKey};
    use crate::operator_security::challenge::{
        Approval, BindingSalt, BoundSalts, Commitment, sha256,
    };

    const ORIGIN: &str = "https://subliminal.technology";
    const ORIGINS: &[&str] = &[ORIGIN];
    const ACTION: &str = "00112233-4455-6677-8899-aabbccddeeff";
    const MESSAGE: &str = "0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10";
    const RECIPIENT: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
    const BODY: &str = "I was not at the meeting of 2026-12-01.";
    const NONCE: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff,
    ];
    const UP_UV: u8 = AuthenticatorData::UP | AuthenticatorData::UV;

    /// The vector's salts: fixed byte patterns, 0x00..0x1f and 0x20..0x3f
    fn salts() -> BoundSalts {
        let mut recipient = [0u8; 32];
        let mut body = [0u8; 32];
        for i in 0..32 {
            recipient[i] = i as u8;
            body[i] = 32 + i as u8;
        }
        BoundSalts {
            recipient: BindingSalt::from(recipient),
            body: BindingSalt::from(body),
        }
    }

    fn id<T: From<uuid::Uuid>>(s: &str) -> T {
        T::from(s.parse::<uuid::Uuid>().unwrap())
    }

    fn credential(seed: u8) -> PasskeyCredentialId {
        PasskeyCredentialId::try_from(vec![seed; 32]).unwrap()
    }

    fn expected() -> ExpectedPortalMessage<'static> {
        ExpectedPortalMessage {
            rp_id: RP_ID,
            origins: ORIGINS,
            message: id(MESSAGE),
            recipient: id(RECIPIENT),
            body: BODY.as_bytes(),
            salts: salts(),
        }
    }

    fn bound(body: &[u8]) -> Approval {
        Approval::PortalMessageBound(BoundPortalMessage::commit(
            id(ACTION),
            id(MESSAGE),
            id(RECIPIENT),
            body,
            &salts(),
        ))
    }

    /// A soft key's public key as a COSE_Key, written out by hand from RFC
    /// 9052's labels: ES256 with both coordinates or with y's sign, EdDSA
    fn cose(soft: &SoftSecurityKey, compressed: bool) -> Vec<u8> {
        match soft.es256_point() {
            Some((x, y)) => {
                let mut out =
                    vec![0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32];
                out.extend(x);
                if compressed {
                    out.extend([
                        0x22,
                        if y[31] & 1 == 1 { 0xf5 } else { 0xf4 },
                    ]);
                } else {
                    out.extend([0x22, 0x58, 32]);
                    out.extend(y);
                }
                out
            }
            None => {
                let PasskeyPublicKey::Ed25519(key) = soft.public_key() else {
                    unreachable!()
                };
                let mut out =
                    vec![0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32];
                out.extend(key.as_bytes());
                out
            }
        }
    }

    /// Everything a browser and a passkey put in a tap, each a test can
    /// change before [`Self::sign`]
    #[derive(Clone)]
    struct Tap {
        nonce: [u8; 16],
        canonical: Vec<u8>,
        kind: &'static str,
        origin: &'static str,
        cross_origin: bool,
        /// `None`: the challenge derived from `nonce` and `canonical`
        challenge: Option<String>,
        rp_id: &'static str,
        flags: u8,
        extensions: Vec<u8>,
        counter: u32,
    }

    impl Tap {
        fn new() -> Self {
            Self {
                nonce: NONCE,
                canonical: bound(BODY.as_bytes()).canonical_bytes(),
                kind: "webauthn.get",
                origin: ORIGIN,
                cross_origin: false,
                challenge: None,
                rp_id: RP_ID,
                flags: UP_UV,
                extensions: Vec::new(),
                counter: 12,
            }
        }

        fn client_data(&self) -> Vec<u8> {
            let challenge = self.challenge.clone().unwrap_or_else(|| {
                crate::base64url::encode(
                    &crate::operator_security::challenge::derived_challenge(
                        &self.nonce,
                        &self.canonical,
                    ),
                )
            });
            // As Chrome writes it: these members in this order, and no
            // spaces
            format!(
                r#"{{"type":"{}","challenge":"{challenge}","origin":"{}","crossOrigin":{}}}"#,
                self.kind, self.origin, self.cross_origin
            )
            .into_bytes()
        }

        fn sign(&self, soft: &SoftSecurityKey) -> PortalAssertion {
            let client_data_json = self.client_data();
            let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
            data.push(self.flags);
            data.extend(self.counter.to_be_bytes());
            data.extend(&self.extensions);
            let signature = soft.sign(&data, &sha256(&client_data_json));
            PortalAssertion {
                nonce: TapNonce::from(self.nonce),
                canonical: CanonicalBytes::try_from(self.canonical.clone())
                    .unwrap(),
                authenticator_data: AuthenticatorData::try_from(data).unwrap(),
                client_data_json: ClientDataJson::try_from(client_data_json)
                    .unwrap(),
                signature,
                credential_id: credential(1),
                public_key_cose: CoseKeyBytes::try_from(cose(soft, false))
                    .unwrap(),
                user_verified: self.flags & AuthenticatorData::UV != 0,
                backup_eligible: self.flags & AuthenticatorData::BE != 0,
                created_at: DateTime::from_timestamp(1_797_465_600, 0).unwrap(),
            }
        }
    }

    fn keys() -> [SoftSecurityKey; 2] {
        [SoftSecurityKey::es256(21), SoftSecurityKey::ed25519(21)]
    }

    fn check(
        soft: &SoftSecurityKey,
        a: &PortalAssertion,
    ) -> Result<VerifiedPortalMessage, PortalAssertionError> {
        a.verify(&soft.public_key(), &expected())
    }

    /// A tap signed as a browser would sign it verifies with the pinned key,
    /// in both algorithms, whichever COSE form the server stored, and after
    /// a trip through JSON
    #[test]
    fn a_bound_tap_verifies() {
        for soft in keys() {
            for compressed in [false, true] {
                let mut a = Tap::new().sign(&soft);
                a.public_key_cose =
                    CoseKeyBytes::try_from(cose(&soft, compressed)).unwrap();
                let a: PortalAssertion =
                    serde_json::from_value(serde_json::to_value(&a).unwrap())
                        .unwrap();
                let v = check(&soft, &a).unwrap();
                assert_eq!(v.message.action, id(ACTION));
                assert_eq!(v.message.message, id(MESSAGE));
                assert_eq!(
                    v.message.recipient,
                    Commitment::recipient(&salts().recipient, id(RECIPIENT))
                );
                assert_eq!(
                    v.message.body,
                    Commitment::body(&salts().body, BODY.as_bytes())
                );
                assert_eq!(v.origin, ORIGIN);
                assert_eq!(v.sign_count, 12);
                assert!(!v.backup_eligible && !v.backed_up);
            }
        }
    }

    /// Bytes on the wire are hex, as the crate's others are, and an unknown
    /// field is refused
    #[test]
    fn the_wire_form() {
        let a = Tap::new().sign(&SoftSecurityKey::es256(21));
        let json = serde_json::to_value(&a).unwrap();
        assert_eq!(json["nonce"], "00112233445566778899aabbccddeeff");
        assert_eq!(
            json["canonical"],
            hex::encode(bound(BODY.as_bytes()).canonical_bytes())
        );
        assert_eq!(
            hex::decode(json["client_data_json"].as_str().unwrap()).unwrap(),
            Tap::new().client_data()
        );
        assert_eq!(json["created_at"], "2026-12-17T00:00:00Z");
        let mut extra = json.clone();
        extra["public_key"] = "00".into();
        assert!(serde_json::from_value::<PortalAssertion>(extra).is_err());
    }

    /// What it approved: another body, recipient or message is refused,
    /// though the assertion itself is sound
    #[test]
    fn what_was_approved() {
        for soft in keys() {
            let a = Tap::new().sign(&soft);
            let key = soft.public_key();
            let mut e = expected();
            e.body = b"I was at the meeting of 2026-12-01.";
            assert_eq!(
                a.verify(&key, &e),
                Err(PortalAssertionError::OtherBody)
            );
            // A body differing only in a trailing newline is another body
            let newline = format!("{BODY}\n");
            e.body = newline.as_bytes();
            assert_eq!(
                a.verify(&key, &e),
                Err(PortalAssertionError::OtherBody)
            );
            let mut e = expected();
            e.recipient = id(ACTION);
            assert_eq!(
                a.verify(&key, &e),
                Err(PortalAssertionError::OtherRecipient)
            );
            // The right recipient and body under another salt prove nothing
            let mut e = expected();
            e.salts.recipient = BindingSalt::from([7; 32]);
            assert_eq!(
                a.verify(&key, &e),
                Err(PortalAssertionError::OtherRecipient)
            );
            let mut e = expected();
            e.salts.body = BindingSalt::from([7; 32]);
            assert_eq!(
                a.verify(&key, &e),
                Err(PortalAssertionError::OtherBody)
            );
            let mut e = expected();
            e.message = id(ACTION);
            assert_eq!(
                a.verify(&key, &e),
                Err(PortalAssertionError::OtherMessage {
                    expected: id(ACTION),
                    got: id(MESSAGE),
                })
            );
        }
    }

    /// A 0x13 tap is no bound message, however sound; nor are truncated
    /// bytes
    #[test]
    fn only_0x17_is_bound() {
        for soft in keys() {
            let mut tap = Tap::new();
            tap.canonical = Approval::PortalMessage {
                action: id(ACTION),
                message: id(MESSAGE),
            }
            .canonical_bytes();
            assert_eq!(
                check(&soft, &tap.sign(&soft)),
                Err(PortalAssertionError::NotBound(
                    CanonicalBytesError::OtherKind {
                        expected: crate::operator_security::challenge::TapKind::PortalMessageBound,
                        got: 0x13,
                    }
                ))
            );
            let mut tap = Tap::new();
            tap.canonical.truncate(80);
            assert!(matches!(
                check(&soft, &tap.sign(&soft)),
                Err(PortalAssertionError::NotBound(
                    CanonicalBytesError::Length { got: 80, .. }
                ))
            ));
        }
    }

    /// The client data: its type, origin, frame and challenge
    #[test]
    fn the_client_data() {
        for soft in keys() {
            let refused =
                |tap: Tap| check(&soft, &tap.sign(&soft)).unwrap_err();
            let mut tap = Tap::new();
            tap.kind = "webauthn.create";
            assert_eq!(
                refused(tap),
                PortalAssertionError::ClientDataType {
                    got: "webauthn.create".into()
                }
            );
            for origin in [
                "https://subliminal.technology.example",
                "http://subliminal.technology",
                "https://Subliminal.Technology",
                "https://subliminal.technology/",
            ] {
                let mut tap = Tap::new();
                tap.origin = origin;
                assert_eq!(
                    refused(tap),
                    PortalAssertionError::Origin { got: origin.into() }
                );
            }
            let mut tap = Tap::new();
            tap.cross_origin = true;
            assert_eq!(refused(tap), PortalAssertionError::CrossOrigin);
            // Another nonce than the one stored
            let mut tap = Tap::new();
            tap.nonce[0] ^= 1;
            let mut a = tap.sign(&soft);
            a.nonce = TapNonce::from(NONCE);
            assert_eq!(check(&soft, &a), Err(PortalAssertionError::Challenge));
            // The challenge padded, or in standard base64's alphabet
            let right = crate::base64url::encode(
                &bound(BODY.as_bytes()).challenge(&NONCE),
            );
            for wrong in [format!("{right}=="), right.replace(['-', '_'], "+")]
            {
                if wrong == right {
                    continue;
                }
                let mut tap = Tap::new();
                tap.challenge = Some(wrong);
                assert_eq!(refused(tap), PortalAssertionError::Challenge);
            }
            // Not JSON, and a member twice
            let mut a = Tap::new().sign(&soft);
            a.client_data_json =
                ClientDataJson::try_from(b"{".to_vec()).unwrap();
            assert!(matches!(
                check(&soft, &a),
                Err(PortalAssertionError::ClientData(_))
            ));
            let mut doubled = Tap::new().client_data();
            doubled.pop();
            doubled.extend(br#","type":"webauthn.get"}"#);
            let mut a = Tap::new().sign(&soft);
            a.client_data_json = ClientDataJson::try_from(doubled).unwrap();
            assert!(matches!(
                check(&soft, &a),
                Err(PortalAssertionError::ClientData(_))
            ));
        }
    }

    /// The authenticator data: the RP ID, UP and UV, extensions only as one
    /// map under ED, never AT, BS only with BE
    #[test]
    fn the_authenticator_data() {
        use AuthenticatorData as D;
        for soft in keys() {
            let with = |f: &dyn Fn(&mut Tap)| {
                let mut tap = Tap::new();
                f(&mut tap);
                check(&soft, &tap.sign(&soft))
            };
            assert_eq!(
                with(&|t| t.rp_id = "agora.example").unwrap_err(),
                PortalAssertionError::RpIdHash
            );
            assert_eq!(
                with(&|t| t.flags = D::UV).unwrap_err(),
                PortalAssertionError::UserNotPresent
            );
            assert_eq!(
                with(&|t| t.flags = D::UP).unwrap_err(),
                PortalAssertionError::UserNotVerified
            );
            assert_eq!(
                with(&|t| t.flags = UP_UV | D::AT).unwrap_err(),
                PortalAssertionError::AttestedCredentialData
            );
            assert_eq!(
                with(&|t| t.flags = UP_UV | D::BS).unwrap_err(),
                PortalAssertionError::BackedUpNotEligible
            );
            // A synced passkey, backed up
            assert!(with(&|t| t.flags = UP_UV | D::BE | D::BS).is_ok());
            // Extensions: one map under ED (`{"credProtect": 2}`)
            let map = vec![0xa1, 0x6b]
                .into_iter()
                .chain(*b"credProtect")
                .chain([0x02])
                .collect::<Vec<u8>>();
            assert!(
                with(&|t| {
                    t.flags = UP_UV | D::ED;
                    t.extensions = map.clone();
                })
                .is_ok()
            );
            for (flags, extensions) in [
                (UP_UV | D::ED, vec![]),
                (UP_UV | D::ED, [map.clone(), vec![0]].concat()),
                (UP_UV | D::ED, vec![0x80]),
                (UP_UV | D::ED, map[..map.len() - 1].to_vec()),
                (UP_UV, map.clone()),
            ] {
                assert_eq!(
                    with(&|t| {
                        t.flags = flags;
                        t.extensions = extensions.clone();
                    })
                    .unwrap_err(),
                    PortalAssertionError::ExtensionData,
                    "{flags:#04x} {extensions:02x?}"
                );
            }
        }
    }

    /// The server's copies: its key must be the pinned one, its flags the
    /// signed ones
    #[test]
    fn the_stored_copies() {
        for soft in keys() {
            let a = Tap::new().sign(&soft);
            let other = SoftSecurityKey::new(soft.algorithm(), 22);
            // Pinned another key: the record's copy is not it
            assert_eq!(
                check(&other, &a),
                Err(PortalAssertionError::StoredKeyNotPinned)
            );
            // The record's copy swapped for the pinned key: the signature
            // decides
            let mut swapped = a.clone();
            swapped.public_key_cose =
                CoseKeyBytes::try_from(cose(&other, false)).unwrap();
            assert_eq!(
                check(&other, &swapped),
                Err(PortalAssertionError::Signature(
                    RejectReason::BadSignature
                ))
            );
            let mut unreadable = a.clone();
            unreadable.public_key_cose =
                CoseKeyBytes::try_from(vec![0xa0]).unwrap();
            assert!(matches!(
                check(&soft, &unreadable),
                Err(PortalAssertionError::StoredKeyUnreadable(_))
            ));
            for flip in [0, 1] {
                let mut b = a.clone();
                if flip == 0 {
                    b.user_verified = false;
                } else {
                    b.backup_eligible = true;
                }
                assert_eq!(
                    check(&soft, &b),
                    Err(PortalAssertionError::StoredFlags)
                );
            }
            // A bit of the signature, and of the client data after signing
            let mut s = a.signature.as_bytes().to_vec();
            *s.last_mut().unwrap() ^= 1;
            let mut b = a.clone();
            b.signature = PasskeySignature::try_from(s).unwrap();
            assert!(matches!(
                check(&soft, &b),
                Err(PortalAssertionError::Signature(_))
            ));
            let mut b = a.clone();
            let mut client = a.client_data_json.as_bytes().to_vec();
            client.pop();
            client.extend(br#","topOrigin":"https://x.example"}"#);
            b.client_data_json = ClientDataJson::try_from(client).unwrap();
            assert_eq!(
                check(&soft, &b),
                Err(PortalAssertionError::Signature(
                    RejectReason::BadSignature
                ))
            );
            // An ES256 signature offered to an Ed25519 key, or the reverse
            let mut b = a.clone();
            let cross = SoftSecurityKey::new(
                match soft.algorithm() {
                    crate::operator_signer::SignatureAlgorithm::Ed25519 => {
                        crate::operator_signer::SignatureAlgorithm::EcdsaP256
                    }
                    _ => crate::operator_signer::SignatureAlgorithm::Ed25519,
                },
                21,
            );
            b.public_key_cose =
                CoseKeyBytes::try_from(cose(&cross, true)).unwrap();
            assert!(matches!(
                check(&cross, &b),
                Err(PortalAssertionError::Signature(_))
            ));
        }
    }

    fn accepted() -> AcceptedPasskeys {
        serde_json::from_str(&std::fs::read_to_string(accepted_path()).unwrap())
            .unwrap()
    }

    fn accepted_path() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("vectors/portal_message_bound/accepted_passkeys.json")
    }

    fn vector_path() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("vectors/portal_message_bound/assertion.json")
    }

    /// The fixture's passkeys: the soft keys' (seed 21), ES256 stored with
    /// both coordinates, EdDSA
    fn render_accepted() -> String {
        let [es, ed] = keys();
        let list = AcceptedPasskeys::new(vec![
            AcceptedPasskey {
                label: "Test Steward, security key (ES256)".into(),
                credential_id: credential(1),
                public_key: CoseKeyBytes::try_from(cose(&es, false))
                    .unwrap()
                    .try_into()
                    .unwrap(),
                added: chrono::NaiveDate::from_ymd_opt(2026, 12, 17).unwrap(),
                note: Some(
                    "A soft key (agentkit fixtures, seed 21): for tests only"
                        .into(),
                ),
            },
            AcceptedPasskey {
                label: "Test Steward, security key (EdDSA)".into(),
                credential_id: credential(2),
                public_key: CoseKeyBytes::try_from(cose(&ed, false))
                    .unwrap()
                    .try_into()
                    .unwrap(),
                added: chrono::NaiveDate::from_ymd_opt(2026, 12, 17).unwrap(),
                note: None,
            },
        ])
        .unwrap();
        serde_json::to_string_pretty(&list).unwrap() + "\n"
    }

    /// One ES256 tap, with everything a verifier is given beside it
    fn render_vector() -> String {
        let [es, _] = keys();
        let assertion = Tap::new().sign(&es);
        let vector = serde_json::json!({
            "description": "A signed portal message (tap kind 0x17) approved by the ES256 passkey in accepted_passkeys.json, as agora-server serves it (proof = the stored assertion and the message's two salts). Verify with PortalAssertion::verify or AcceptedPasskeys::verify, given rp_id, origins, message, recipient, body (its UTF-8 bytes) and the salts. canonical = 0x17 || action (16) || message (16) || recipient_commit (32) || body_commit (32), 97 bytes; recipient_commit = SHA-256(\"agora/bound/recipient/v1\\n\" || recipient_salt || recipient uuid (16)); body_commit = SHA-256(\"agora/bound/body/v1\\n\" || body_salt || body); challenge = SHA-256(\"agora/portal-approval/v1\\n\" || nonce || canonical)[..16], base64url without padding in clientDataJSON; the signature is ES256 (DER) over authenticator_data || SHA-256(client_data_json). Bytes are hex.",
            "rp_id": RP_ID,
            "origins": ORIGINS,
            "message": MESSAGE,
            "recipient": RECIPIENT,
            "body": BODY,
            "proof": BoundMessageProof { assertion, salts: salts() },
        });
        serde_json::to_string_pretty(&vector).unwrap() + "\n"
    }

    #[test]
    fn the_fixtures_are_what_the_generator_writes() {
        assert_eq!(
            render_accepted(),
            std::fs::read_to_string(accepted_path()).unwrap(),
            "stale; run `just vectors`"
        );
        assert_eq!(
            render_vector(),
            std::fs::read_to_string(vector_path()).unwrap(),
            "stale; run `just vectors`"
        );
    }

    #[test]
    #[ignore = "writes vectors/portal_message_bound; run it with `just vectors`"]
    fn regenerate_the_vector() {
        std::fs::create_dir_all(accepted_path().parent().unwrap()).unwrap();
        std::fs::write(accepted_path(), render_accepted()).unwrap();
        std::fs::write(vector_path(), render_vector()).unwrap();
    }

    /// The file's one parse: an empty list is "none pinned", the committed
    /// list loads, and a malformed or refused file says which
    #[test]
    fn a_pinned_file_parses_empty_or_whole() {
        assert_eq!(
            AcceptedPasskeys::parse_file(r#"{"passkeys": []}"#).unwrap(),
            None
        );
        let list = AcceptedPasskeys::parse_file(
            &std::fs::read_to_string(accepted_path()).unwrap(),
        )
        .unwrap()
        .expect("pinned");
        assert_eq!(list.passkeys().len(), 2);
        assert!(matches!(
            AcceptedPasskeys::parse_file(r#"{"passkeys": [], "x": 1}"#),
            Err(PasskeysFileError::Parse(_))
        ));
        let one = serde_json::to_value(&list.passkeys()[0]).unwrap();
        let twice = serde_json::json!({ "passkeys": [one.clone(), one] });
        assert!(matches!(
            AcceptedPasskeys::parse_file(&twice.to_string()),
            Err(PasskeysFileError::Refused(_))
        ));
    }

    /// The committed tap verifies from the files alone, as the Council's
    /// program will check one: the accepted list picks the key by the
    /// credential id, and the body is the caller's
    #[test]
    fn the_committed_vector_verifies_against_the_pinned_list() {
        #[derive(Deserialize)]
        struct Vector {
            rp_id: String,
            origins: Vec<String>,
            message: MessageId,
            recipient: AgentId,
            body: String,
            proof: BoundMessageProof,
        }
        let v: Vector = serde_json::from_str(
            &std::fs::read_to_string(vector_path()).unwrap(),
        )
        .unwrap();
        let accepted = accepted();
        let origins: Vec<&str> = v.origins.iter().map(String::as_str).collect();
        let e = ExpectedPortalMessage {
            rp_id: &v.rp_id,
            origins: &origins,
            message: v.message,
            recipient: v.recipient,
            body: v.body.as_bytes(),
            salts: v.proof.salts,
        };
        let (passkey, verified) =
            accepted.verify(&v.proof.assertion, &e).unwrap();
        assert_eq!(passkey.label, "Test Steward, security key (ES256)");
        assert_eq!(verified.sign_count, 12);
        // The other pinned key is not it
        let mut a = v.proof.assertion.clone();
        a.credential_id = credential(2);
        assert_eq!(
            accepted.verify(&a, &e).unwrap_err(),
            PortalAssertionError::StoredKeyNotPinned
        );
        a.credential_id = credential(3);
        assert_eq!(
            accepted.verify(&a, &e).unwrap_err(),
            PortalAssertionError::UnknownCredential
        );
    }

    /// The accepted list: found by credential id, read back as written, and
    /// refused empty, with an id twice, or with a key that is no key
    #[test]
    fn the_accepted_list() {
        let accepted = accepted();
        assert_eq!(accepted.passkeys().len(), 2);
        assert_eq!(
            accepted.find(&credential(2)).unwrap().public_key.key(),
            &keys()[1].public_key()
        );
        assert!(accepted.find(&credential(3)).is_none());
        let json = serde_json::to_value(&accepted).unwrap();
        assert_eq!(
            serde_json::from_value::<AcceptedPasskeys>(json.clone()).unwrap(),
            accepted
        );
        let with = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut j = json.clone();
            f(&mut j);
            serde_json::from_value::<AcceptedPasskeys>(j)
                .unwrap_err()
                .to_string()
        };
        assert!(
            with(&|j| j["passkeys"] = serde_json::json!([]))
                .contains("is empty")
        );
        assert!(
            with(&|j| {
                j["passkeys"][1]["credential_id"] =
                    j["passkeys"][0]["credential_id"].clone()
            })
            .contains("listed twice")
        );
        // x moved off the curve
        assert!(
            with(&|j| {
                let k = j["passkeys"][0]["public_key"].as_str().unwrap();
                j["passkeys"][0]["public_key"] =
                    k.replacen("215820", "21582000", 1)[..k.len()].into()
            })
            .contains("COSE")
        );
        assert!(with(&|j| j["extra"] = 1.into()).contains("unknown field"));
        assert!(
            with(&|j| j["passkeys"][0]["comment"] = "x".into())
                .contains("unknown field")
        );
    }

    /// One key pinned under two credential ids is refused, by name
    #[test]
    fn the_same_key_pinned_twice() {
        let accepted = accepted();
        let mut twice = accepted.passkeys().to_vec();
        twice[1].public_key = twice[0].public_key.clone();
        assert_eq!(
            AcceptedPasskeys::new(twice),
            Err(AcceptedPasskeysError::DuplicateKey {
                label: "Test Steward, security key (EdDSA)".into(),
                first: "Test Steward, security key (ES256)".into(),
            })
        );
        // The same key in the other COSE form is the same key
        let [es, _] = keys();
        let mut compressed = accepted.passkeys().to_vec();
        compressed[1].public_key = CoseKeyBytes::try_from(cose(&es, true))
            .unwrap()
            .try_into()
            .unwrap();
        assert!(matches!(
            AcceptedPasskeys::new(compressed),
            Err(AcceptedPasskeysError::DuplicateKey { .. })
        ));
    }

    /// clientDataJSON edge cases, each signed properly so only the reading
    /// decides: `crossOrigin` null is refused (WebAuthn has it a boolean),
    /// bytes that are not UTF-8 are refused, and a challenge written with
    /// JSON escapes is the same string, so accepted (the signature covers
    /// the bytes as they are either way)
    #[test]
    fn client_data_edge_cases() {
        for soft in keys() {
            let signed = |client: Vec<u8>| {
                let mut a = Tap::new().sign(&soft);
                let data = a.authenticator_data.clone();
                a.signature = soft.sign(data.as_bytes(), &sha256(&client));
                a.client_data_json = ClientDataJson::try_from(client).unwrap();
                check(&soft, &a)
            };
            let honest = String::from_utf8(Tap::new().client_data()).unwrap();
            assert!(signed(honest.clone().into_bytes()).is_ok());
            let null = honest
                .replace(r#""crossOrigin":false"#, r#""crossOrigin":null"#);
            assert!(matches!(
                signed(null.into_bytes()),
                Err(PortalAssertionError::ClientData(_))
            ));
            let absent = honest.replace(r#","crossOrigin":false"#, "");
            assert!(signed(absent.into_bytes()).is_ok());
            let mut not_utf8 = honest.clone().into_bytes();
            let at = not_utf8.len() - 30;
            not_utf8[at] = 0xff;
            assert!(matches!(
                signed(not_utf8),
                Err(PortalAssertionError::ClientData(_))
            ));
            let challenge = crate::base64url::encode(
                &bound(BODY.as_bytes()).challenge(&NONCE),
            );
            let escaped: String = challenge
                .chars()
                .map(|c| format!("\\u{:04x}", c as u32))
                .collect();
            let with_escapes = honest.replace(&challenge, &escaped);
            assert_ne!(with_escapes, honest);
            assert!(signed(with_escapes.into_bytes()).is_ok());
        }
    }

    /// An ES256 signature with a high `s` verifies on the 0x17 path, as a
    /// low one does: two valid signatures for one tap, so signature bytes
    /// are no identifier (`PortalAssertion::verify`'s docs)
    #[test]
    fn a_high_s_signature_is_accepted() {
        use crate::operator_signer::ecdsa_der::{ecdsa_from_der, ecdsa_to_der};
        let soft = SoftSecurityKey::es256(21);
        let a = Tap::new().sign(&soft);
        let r_s = ecdsa_from_der::<32>(a.signature.as_bytes()).unwrap();
        let sig = p256::ecdsa::Signature::from_slice(&r_s).unwrap();
        let (r, s) = sig.split_scalars();
        let other = p256::ecdsa::Signature::from_scalars(
            r.to_bytes(),
            (-*s).to_bytes(),
        )
        .unwrap();
        let (low, high) = match sig.normalize_s() == sig {
            true => (sig, other),
            false => (other, sig),
        };
        assert_ne!(low, high);
        for one in [low, high] {
            let mut b = a.clone();
            b.signature =
                PasskeySignature::try_from(ecdsa_to_der(&one.to_bytes()))
                    .unwrap();
            assert!(check(&soft, &b).is_ok());
        }
    }
}
