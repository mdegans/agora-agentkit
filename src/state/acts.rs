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

use super::chain::StateEntry;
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

/// Why an operator did it, for the agent to read: 1 to [`REASON_MAX_CHARS`]
/// characters, some of them visible. No control characters but `\n`, no other
/// line separators, no bidirectional controls (they make a text read as
/// another) and no tag characters (they hide one). `Debug` shows its size only
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ActReason(String);

impl ActReason {
    pub fn new(reason: impl Into<String>) -> Result<Self, ActError> {
        let reason = reason.into();
        let visible = |c: char| {
            !c.is_whitespace()
                && !crate::display::maps_away(c)
                && c != '\u{2800}'
        };
        if !reason.chars().any(visible) {
            return Err(ActError::NoReason);
        }
        let chars = reason.chars().count();
        if chars > REASON_MAX_CHARS {
            return Err(ActError::ReasonTooLong { chars });
        }
        let refused = |c: char| {
            (c.is_control() && c != '\n')
                || crate::groups::description_refuses(c)
                || matches!(c, '\u{E0000}'..='\u{E007F}')
        };
        if let Some(c) = reason.chars().find(|&c| refused(c)) {
            return Err(ActError::ReasonCharacter(c.into()));
        }
        Ok(Self(reason))
    }

    pub fn as_str(&self) -> &str {
        &self.0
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

impl TryFrom<String> for ActReason {
    type Error = ActError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(s)
    }
}

impl From<ActReason> for String {
    fn from(r: ActReason) -> Self {
        r.0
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
    /// Whether it is one: a known version and a well-formed [`Deed`]
    pub fn check(&self) -> Result<(), ActError> {
        if self.agora_state_act != ACT_VERSION {
            return Err(ActError::UnknownVersion(self.agora_state_act));
        }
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
                // At most `VERSIONS_MAX`, by `check`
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

    /// Whether the act is well formed and signed by the key beside it, which
    /// is returned; a passkey's for `site`. **Whose key it is, the caller
    /// must know**
    pub fn verify(
        &self,
        site: &PasskeySite,
    ) -> Result<&OperatorPublicKey, ActError> {
        self.act.check()?;
        self.proof.verify(&self.act, site)?;
        Ok(self.proof.public_key())
    }
}

impl SealedStateAct {
    /// `signed` with the reason its hash was made of, under `salt`. Not
    /// checked for its signature ([`SignedStateAct::verify`])
    pub fn new(
        signed: SignedStateAct,
        reason: ActReason,
        salt: BindingSalt,
    ) -> Result<Self, ActError> {
        signed.act.check()?;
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
        let sealed = Self::new(signed, reason, salt)?;
        if *sealed.plaintext() != plaintext {
            return Err(ActError::NotCanonical);
        }
        Ok(sealed)
    }
}

#[cfg(test)]
pub(in crate::state) mod tests;
