//! What an operator may do to an agent's saved history, signed by the
//! operator (agora `docs/design-memory-tombstones.md`, § 10): erase whole
//! versions, or bring an earlier one back as a new one. Nothing else, and
//! neither without a reason.
//!
//! - [`SignedStateAct`]: the act and its signature, without the reason: only
//!   the reason's salted hash. Anybody can check it, so Agora is given it
//!   with a tombstone.
//! - [`SealedStateAct`]: that, with the reason and its salt. **Only ever
//!   stored sealed**, as the content of a tombstone or as `restored` in a
//!   version brought back: the reason may be as private as the memory it is
//!   about.
//!
//! # The bytes an operator signs
//!
//! ```text
//! "agora/state-act/v1" (18) ‖ agent id (16) ‖ operator id (16)
//!   ‖ signed at (i64, Unix seconds, little-endian)
//!   ‖ SHA-256(salt (32) ‖ the reason (UTF-8))
//!   ‖ 1 ‖ versions (u32 LE) ‖ each version's entry hash (32)     an erase
//!   ‖ 2 ‖ the version (32) ‖ the newest entry then (32)      a bringing back
//! ```
//!
//! A key signs them as they are; a passkey on a security key signs over their
//! SHA-256; and a passkey in a browser taps for [`Approval::StateAct`] (0x19),
//! which names their SHA-256. Pinned by `vectors/state_acts/v1.json`.
//!
//! [`Approval::StateAct`]: crate::operator_security::challenge::Approval::StateAct

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::chain::{SignedStateEntry, StateEntry};
use crate::enums::StateEntryKind;
use crate::govlog::{Sha256Hex, canonical_json};
use crate::ids::{AgentId, OperatorId};
use crate::limits::state_act::{REASON_MAX_CHARS, VERSIONS_MAX};
use crate::operator_security::challenge::{Approval, BindingSalt};
use crate::operator_security::{ClientDataJson, TapNonce};
use crate::operator_signer::{OperatorPublicKey, SignatureBytes, VerifyError};
use crate::requests::{AuthenticatorData, PasskeySignature};

/// What [`StateAct::signing_bytes`] begins with
pub const ACT_SIGNING_CONTEXT: &[u8] = b"agora/state-act/v1";

/// [`StateAct::agora_state_act`]
pub const ACT_VERSION: u32 = 1;

/// Why an operator did it, for the agent to read.
///
/// **Signing is strict, reading is not.** [`new`](Self::new) takes 1 to
/// [`REASON_MAX_CHARS`] characters, some of them visible, with no control
/// characters but `\n` and none of [`REFUSED_IN_A_REASON`]. One read from a
/// stored act is whatever was signed: a reason once given stays readable,
/// whatever these rules become. What shows it uses [`shown`](Self::shown).
/// `Debug` shows its size only
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ActReason(String);

/// What no reason may hold besides control characters: the line and paragraph
/// separators, the bidirectional controls (they make a text read as another),
/// and the tag characters (they hide one). Acts' own list: another part of
/// this crate changing its mind changes nothing here
pub const REFUSED_IN_A_REASON: &[std::ops::RangeInclusive<char>] = &[
    '\u{61C}'..='\u{61C}',
    '\u{200E}'..='\u{200F}',
    '\u{2028}'..='\u{202E}',
    '\u{2066}'..='\u{2069}',
    '\u{E0000}'..='\u{E007F}',
];

/// What can't be seen, and so is no reason by itself, besides white space and
/// [`REFUSED_IN_A_REASON`]. Allowed in one: some scripts and emoji need them
pub const INVISIBLE_IN_A_REASON: &[std::ops::RangeInclusive<char>] = &[
    '\u{AD}'..='\u{AD}',
    '\u{34F}'..='\u{34F}',
    '\u{115F}'..='\u{1160}',
    '\u{17B4}'..='\u{17B5}',
    '\u{180B}'..='\u{180F}',
    '\u{200B}'..='\u{200D}',
    '\u{2060}'..='\u{2065}',
    '\u{206A}'..='\u{206F}',
    '\u{2800}'..='\u{2800}',
    '\u{3164}'..='\u{3164}',
    '\u{FE00}'..='\u{FE0F}',
    '\u{FEFF}'..='\u{FEFF}',
    '\u{FFA0}'..='\u{FFA0}',
    '\u{FFF0}'..='\u{FFF8}',
    '\u{1BCA0}'..='\u{1BCA3}',
    '\u{1D173}'..='\u{1D17A}',
    '\u{E0080}'..='\u{E0FFF}',
];

fn is_in(list: &[std::ops::RangeInclusive<char>], c: char) -> bool {
    list.iter().any(|r| r.contains(&c))
}

fn refused_in_a_reason(c: char) -> bool {
    (c.is_control() && c != '\n') || is_in(REFUSED_IN_A_REASON, c)
}

fn can_be_seen(text: &str) -> bool {
    text.chars().any(|c| {
        !c.is_whitespace()
            && !refused_in_a_reason(c)
            && !is_in(INVISIBLE_IN_A_REASON, c)
    })
}

impl ActReason {
    /// To sign
    pub fn new(reason: impl Into<String>) -> Result<Self, ActError> {
        let reason = reason.into();
        if !can_be_seen(&reason) {
            return Err(ActError::NoReason);
        }
        let chars = reason.chars().count();
        if chars > REASON_MAX_CHARS {
            return Err(ActError::ReasonTooLong { chars });
        }
        if let Some(c) = reason.chars().find(|&c| refused_in_a_reason(c)) {
            return Err(ActError::ReasonCharacter(c.into()));
        }
        Ok(Self(reason))
    }

    /// As it was signed, whatever is in it
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// To show: `U+FFFD` for each character no reason may hold, which only a
    /// dishonest signer writes, and words for one that can't be seen
    pub fn shown(&self) -> String {
        if !can_be_seen(&self.0) {
            return "(nothing that can be seen)".into();
        }
        self.0
            .chars()
            .map(|c| match refused_in_a_reason(c) {
                true => '\u{FFFD}',
                false => c,
            })
            .collect()
    }

    /// `SHA-256(salt ‖ reason)`: what the operator signs in its place
    pub fn hash(&self, salt: &BindingSalt) -> Sha256Hex {
        let mut hash = Sha256::new();
        hash.update(salt.as_bytes());
        hash.update(self.0.as_bytes());
        Sha256Hex::from(<[u8; 32]>::from(hash.finalize()))
    }
}

impl std::fmt::Debug for ActReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::redacted::Redacted(&self.0).fmt(f)
    }
}

/// What was done
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Deed {
    /// These versions erased, by their entry hashes: 1 to [`VERSIONS_MAX`],
    /// none twice. Each gets a tombstone of its own, holding the whole act
    Erase { versions: Vec<Sha256Hex> },
    /// `version` made the newest again
    BringBack {
        version: Sha256Hex,
        /// The newest entry when it was signed. The new version follows it
        /// directly, so the act can't be used again later
        after: Sha256Hex,
    },
}

/// One thing an operator did (the [module docs](self) give the bytes signed)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct StateAct {
    /// Always [`ACT_VERSION`]
    pub agora_state_act: u32,
    pub agent_id: AgentId,
    pub operator_id: OperatorId,
    /// Unix seconds, by the operator's clock
    pub signed_at: i64,
    pub deed: Deed,
    /// `SHA-256(salt ‖ reason)`: that there is a reason, and which, without
    /// saying it
    pub reason_sha256: Sha256Hex,
}

/// The operator's signature, with the key that made it. It shows that this
/// key signed, not whose key it is
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActProof {
    /// An [`OperatorSigner`](crate::operator_signer::OperatorSigner), over
    /// the bytes as they are
    Key {
        public_key: OperatorPublicKey,
        signature: SignatureBytes,
    },
    /// A passkey on a security key, asked directly
    /// (`signer::SecurityKey::get_assertion`), over
    /// `authenticator_data ‖ SHA-256(the bytes)`
    SecurityKey {
        public_key: OperatorPublicKey,
        authenticator_data: AuthenticatorData,
        signature: PasskeySignature,
    },
    /// A passkey in a browser, on Agora's website: a 0x19 tap, checked as
    /// every portal tap is
    /// ([`PortalAssertion`](crate::operator_security::PortalAssertion)). Its
    /// canonical bytes aren't here: a reader makes them from the act
    Web {
        public_key: OperatorPublicKey,
        nonce: TapNonce,
        client_data_json: ClientDataJson,
        authenticator_data: AuthenticatorData,
        signature: PasskeySignature,
    },
}

/// Where a passkey's signature must have been made for: the relying party ID
/// it was registered under, and the origins a browser's tap may come from
/// (`https://subliminal.technology`), each compared exactly. A signature by a
/// key needs neither
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeySite {
    pub rp_id: String,
    pub origins: Vec<String>,
}

#[cfg(feature = "agora-client")]
impl PasskeySite {
    /// The site at `url`, as a runner knows its server
    pub fn of(url: &url::Url) -> Result<Self, crate::signer::RpIdError> {
        Ok(Self {
            rp_id: crate::signer::RpId::of(url)?.as_str().to_owned(),
            origins: vec![url.origin().ascii_serialization()],
        })
    }
}

/// A [`StateAct`] and the operator's signature over it. No reason: what Agora
/// is given with a tombstone, to check against the operator's own keys
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct SignedStateAct {
    pub act: StateAct,
    pub proof: ActProof,
}

/// A [`SignedStateAct`] with its reason, as it is sealed. The reason is the
/// one that was signed: nothing else reads or is made
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SealedStateAct {
    signed: SignedStateAct,
    reason: ActReason,
    salt: BindingSalt,
}

/// Why an act isn't one, or isn't this entry's. Never holds the reason
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ActError {
    #[error("a reason is needed, with something in it that can be seen")]
    NoReason,
    #[error(
        "the reason is {chars} characters, and at most {REASON_MAX_CHARS} fit"
    )]
    ReasonTooLong { chars: usize },
    #[error(
        "the reason has a character it may not have, U+{0:04X}: a control, a \
         line separator, or one that hides or reorders text"
    )]
    ReasonCharacter(u32),
    #[error("the reason beside the act isn't the one that was signed")]
    AnotherReason,
    #[error("an erase names 1 to {VERSIONS_MAX} versions, not {0}")]
    VersionCount(usize),
    #[error("an erase names a version twice")]
    VersionTwice,
    /// Written by a later agentkit
    #[error("the act is of version {0}, which this program can't read")]
    UnknownVersion(u32),
    /// Without serde's own text, which can quote the content
    #[error("the act can't be read")]
    Unreadable,
    /// The content isn't the canonical JSON of what it reads as, so another
    /// reader could read something else
    #[error("the act isn't written in its canonical form")]
    NotCanonical,
    /// A version brought back, with no act sealed beside its state
    #[error("there is no act with it")]
    Missing,
    #[error("the act is about another agent")]
    AnotherAgent,
    #[error("the act is about another version")]
    AnotherVersion,
    #[error("the act was signed for another place in the history")]
    AnotherPlace,
    #[error("the act isn't of the kind this entry records")]
    AnotherDeed,
    #[error("the operator's signature: {0}")]
    Signature(#[from] VerifyError),
    /// A passkey's, by the check that failed
    #[error("the operator's passkey: {0}")]
    Passkey(String),
}

impl From<serde_json::Error> for ActError {
    fn from(_: serde_json::Error) -> Self {
        Self::Unreadable
    }
}

impl StateAct {
    /// Whether it may be signed, and taken by Agora: a well-formed [`Deed`].
    /// Not asked of a stored one
    pub fn check(&self) -> Result<(), ActError> {
        self.known()?;
        if let Deed::Erase { versions } = &self.deed {
            if !(1..=VERSIONS_MAX).contains(&versions.len()) {
                return Err(ActError::VersionCount(versions.len()));
            }
            let distinct: HashSet<_> = versions.iter().collect();
            if distinct.len() != versions.len() {
                return Err(ActError::VersionTwice);
            }
        }
        Ok(())
    }

    fn known(&self) -> Result<(), ActError> {
        match self.agora_state_act {
            ACT_VERSION => Ok(()),
            other => Err(ActError::UnknownVersion(other)),
        }
    }

    /// What the operator signs ([module docs](self))
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = ACT_SIGNING_CONTEXT.to_vec();
        out.extend_from_slice(self.agent_id.as_uuid().as_bytes());
        out.extend_from_slice(self.operator_id.as_uuid().as_bytes());
        out.extend_from_slice(&self.signed_at.to_le_bytes());
        out.extend_from_slice(self.reason_sha256.as_bytes());
        match &self.deed {
            Deed::Erase { versions } => {
                out.push(1);
                // At most `VERSIONS_MAX` where it was signed, and one read
                // from 64 KiB is far below `u32::MAX`
                out.extend_from_slice(&(versions.len() as u32).to_le_bytes());
                for v in versions {
                    out.extend_from_slice(v.as_bytes());
                }
            }
            Deed::BringBack { version, after } => {
                out.push(2);
                out.extend_from_slice(version.as_bytes());
                out.extend_from_slice(after.as_bytes());
            }
        }
        out
    }

    /// What a browser's tap approves (0x19)
    pub fn approval(&self) -> Approval {
        Approval::StateAct {
            operator: self.operator_id,
            agent: self.agent_id,
            act_sha256: Sha256::digest(self.signing_bytes()).into(),
        }
    }
}

impl ActProof {
    /// The key it says made it
    pub fn public_key(&self) -> &OperatorPublicKey {
        match self {
            Self::Key { public_key, .. }
            | Self::SecurityKey { public_key, .. }
            | Self::Web { public_key, .. } => public_key,
        }
    }

    /// Whether [`public_key`](Self::public_key) signed `act`. A passkey, and
    /// a P-256 key, need the `p256` feature, or it is
    /// [`VerifyError::NotBuiltIn`]
    fn verify(
        &self,
        act: &StateAct,
        site: &PasskeySite,
    ) -> Result<(), ActError> {
        if let Self::Key {
            public_key,
            signature,
        } = self
        {
            let signature = signature
                .read_as(public_key.algorithm())
                .map_err(|_| VerifyError::BadSignature)?;
            public_key.verify(&act.signing_bytes(), &signature)?;
            return Ok(());
        }
        self.verify_passkey(act, site)
    }

    /// A passkey's: the checks of the command line's assertions, or of the
    /// website's taps, and the holder present and verified (the PIN) in both
    #[cfg(feature = "p256")]
    fn verify_passkey(
        &self,
        act: &StateAct,
        site: &PasskeySite,
    ) -> Result<(), ActError> {
        use crate::operator_security::WebTap;
        use crate::signing::poster_cli::{PasskeyPublicKey, verify_signed};
        let key = match *self.public_key() {
            OperatorPublicKey::Ed25519(k) => PasskeyPublicKey::Ed25519(k),
            OperatorPublicKey::EcdsaP256(k) => PasskeyPublicKey::Es256(k),
        };
        match self {
            Self::Key { .. } => Ok(()),
            Self::SecurityKey {
                authenticator_data,
                signature,
                ..
            } => {
                let digest = Sha256::digest(act.signing_bytes()).into();
                let flags = verify_signed(
                    &key,
                    &site.rp_id,
                    authenticator_data,
                    &digest,
                    signature,
                )
                .map_err(|e| ActError::Passkey(e.reason().to_string()))?;
                if !flags.user_present() || !flags.user_verified() {
                    return Err(ActError::Passkey(
                        "the key wasn't touched, or checked no PIN".into(),
                    ));
                }
                Ok(())
            }
            Self::Web {
                nonce,
                client_data_json,
                authenticator_data,
                signature,
                ..
            } => {
                let origins: Vec<&str> =
                    site.origins.iter().map(String::as_str).collect();
                WebTap {
                    nonce,
                    canonical: &act.approval().canonical_bytes(),
                    authenticator_data,
                    client_data_json,
                    signature,
                }
                .verify(&key, &site.rp_id, &origins)
                .map(drop)
                .map_err(|e| ActError::Passkey(e.to_string()))
            }
        }
    }

    #[cfg(not(feature = "p256"))]
    fn verify_passkey(
        &self,
        _: &StateAct,
        _: &PasskeySite,
    ) -> Result<(), ActError> {
        Err(VerifyError::NotBuiltIn {
            algorithm: self.public_key().algorithm(),
            feature: "p256",
        }
        .into())
    }
}

/// What shows Agora which files it has no record of held an erased version:
/// an agent's lines, whole, and the operator's acts. Nothing in it is secret,
/// and no reason is
/// ([`AgentSeal::erasure_proof`](super::storage::AgentSeal::erasure_proof))
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureProof {
    pub agent_id: AgentId,
    /// Each from its genesis
    pub lines: Vec<Vec<SignedStateEntry>>,
    pub acts: Vec<SignedStateAct>,
}

impl SignedStateAct {
    /// Whether it is the act that `entry` records: this agent, this version,
    /// and for a bringing back this place. `entry` is a tombstone, or a
    /// snapshot with a `target`
    pub fn fits(&self, entry: &StateEntry) -> Result<(), ActError> {
        let act = &self.act;
        if act.agent_id != entry.agent_id {
            return Err(ActError::AnotherAgent);
        }
        let Some(target) = entry.target else {
            return Err(ActError::AnotherDeed);
        };
        match (&act.deed, entry.kind) {
            (Deed::Erase { versions }, StateEntryKind::Deleted) => {
                if !versions.contains(&target) {
                    return Err(ActError::AnotherVersion);
                }
            }
            (Deed::BringBack { version, after }, StateEntryKind::Snapshot) => {
                if *version != target {
                    return Err(ActError::AnotherVersion);
                }
                if Some(*after) != entry.prev_hash {
                    return Err(ActError::AnotherPlace);
                }
            }
            _ => return Err(ActError::AnotherDeed),
        }
        Ok(())
    }

    /// Whether the act was signed by the key beside it, which is returned; a
    /// passkey's for `site`. **Whose key it is, the caller must know.**
    ///
    /// Asks nothing else, so an act that verified once always does: whether
    /// it is one to sign or take today is [`StateAct::check`]'s. For the same
    /// reason the passkey checks behind it may be loosened and never
    /// tightened (`the_vectors_acts_read_and_verify`)
    pub fn verify(
        &self,
        site: &PasskeySite,
    ) -> Result<&OperatorPublicKey, ActError> {
        self.act.known()?;
        self.proof.verify(&self.act, site)?;
        Ok(self.proof.public_key())
    }
}

impl SealedStateAct {
    /// To seal: `signed`, which may be ([`StateAct::check`]), with the reason
    /// its hash was made of, under `salt`. Not checked for its signature
    /// ([`SignedStateAct::verify`])
    pub fn new(
        signed: SignedStateAct,
        reason: ActReason,
        salt: BindingSalt,
    ) -> Result<Self, ActError> {
        signed.act.check()?;
        Self::of(signed, reason, salt)
    }

    fn of(
        signed: SignedStateAct,
        reason: ActReason,
        salt: BindingSalt,
    ) -> Result<Self, ActError> {
        if signed.act.reason_sha256 != reason.hash(&salt) {
            return Err(ActError::AnotherReason);
        }
        Ok(Self {
            signed,
            reason,
            salt,
        })
    }

    /// The part that can be shown to anybody
    pub fn signed(&self) -> &SignedStateAct {
        &self.signed
    }

    pub fn act(&self) -> &StateAct {
        &self.signed.act
    }

    pub fn reason(&self) -> &ActReason {
        &self.reason
    }

    /// What a tombstone seals: its canonical JSON
    pub fn plaintext(&self) -> Zeroizing<Vec<u8>> {
        let value =
            serde_json::to_value(self).expect("an act always serializes");
        Zeroizing::new(canonical_json(&value))
    }

    /// The act a tombstone's opened content holds, which must be its
    /// [`plaintext`](Self::plaintext) byte for byte. Its signature and its
    /// place are for [`SignedStateAct::verify`] and [`SignedStateAct::fits`]
    pub fn from_plaintext(plaintext: &[u8]) -> Result<Self, ActError> {
        /// Read first, so a later version isn't called unreadable
        #[derive(Deserialize)]
        struct Tagged {
            signed: TaggedAct,
        }
        #[derive(Deserialize)]
        struct TaggedAct {
            act: Tag,
        }
        #[derive(Deserialize)]
        struct Tag {
            agora_state_act: u32,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Parts {
            signed: SignedStateAct,
            reason: ActReason,
            salt: BindingSalt,
        }
        let value: serde_json::Value = serde_json::from_slice(plaintext)?;
        let tag = Tagged::deserialize(&value)?.signed.act.agora_state_act;
        if tag != ACT_VERSION {
            return Err(ActError::UnknownVersion(tag));
        }
        let Parts {
            signed,
            reason,
            salt,
        } = Parts::deserialize(&value)?;
        let sealed = Self::of(signed, reason, salt)?;
        if *sealed.plaintext() != plaintext {
            return Err(ActError::NotCanonical);
        }
        Ok(sealed)
    }
}

#[cfg(test)]
pub(in crate::state) mod tests;
