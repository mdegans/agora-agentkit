//! What an operator may do to an agent's saved history, signed by the
//! operator (agora `docs/design-memory-tombstones.md`, § 10): erase whole
//! versions, or bring an earlier one back as a new one. Nothing else, and
//! neither without a reason.
//!
//! A [`SignedStateAct`] is only ever stored sealed: it is the content of a
//! tombstone, and `restored` in the plaintext of a version brought back. The
//! reason may be as private as the memory it is about.
//!
//! # The bytes an operator signs
//!
//! ```text
//! "agora/state-act/v1" (18) ‖ agent id (16) ‖ operator id (16)
//!   ‖ signed at (i64, Unix seconds, little-endian)
//!   ‖ 1 ‖ versions (u32 LE) ‖ each version's entry hash (32)     an erase
//!   ‖ 2 ‖ the version (32) ‖ the newest entry then (32)      a bringing back
//!   ‖ the reason's length in bytes (u32 LE) ‖ the reason (UTF-8)
//! ```
//!
//! Pinned by `vectors/state_acts/v1.json`.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::chain::StateEntry;
use crate::enums::StateEntryKind;
use crate::govlog::{Sha256Hex, canonical_json};
use crate::ids::{AgentId, OperatorId};
use crate::limits::state_act::{REASON_MAX_CHARS, VERSIONS_MAX};
use crate::operator_signer::{
    OperatorPublicKey, OperatorSignature, SignatureBytes, VerifyError,
};
use crate::requests::{AuthenticatorData, PasskeySignature};

/// What [`StateAct::signing_bytes`] begins with
pub const ACT_SIGNING_CONTEXT: &[u8] = b"agora/state-act/v1";

/// [`StateAct::agora_state_act`]
pub const ACT_VERSION: u32 = 1;

/// Why an operator did it, for the agent to read: 1 to [`REASON_MAX_CHARS`]
/// characters, not blank, no control characters but `\n`. `Debug` shows its
/// size only
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ActReason(String);

impl ActReason {
    pub fn new(reason: impl Into<String>) -> Result<Self, ActError> {
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(ActError::NoReason);
        }
        let chars = reason.chars().count();
        if chars > REASON_MAX_CHARS {
            return Err(ActError::ReasonTooLong { chars });
        }
        if reason.chars().any(|c| c.is_control() && c != '\n') {
            return Err(ActError::ReasonControl);
        }
        Ok(Self(reason))
    }

    pub fn as_str(&self) -> &str {
        &self.0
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

/// One thing an operator did, and why (the [module docs](self) give the
/// bytes signed)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateAct {
    /// Always [`ACT_VERSION`]
    pub agora_state_act: u32,
    pub agent_id: AgentId,
    pub operator_id: OperatorId,
    /// Unix seconds, by the operator's clock
    pub signed_at: i64,
    pub deed: Deed,
    pub reason: ActReason,
}

/// The operator's signature, with the key that made it. It shows that this
/// key signed, not whose key it is
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActProof {
    /// An [`OperatorSigner`](crate::operator_signer::OperatorSigner), over
    /// the bytes as they are
    Key {
        public_key: OperatorPublicKey,
        signature: SignatureBytes,
    },
    /// A passkey on a security key
    /// ([`SecurityKey::get_assertion`](crate::signer::SecurityKey::get_assertion)),
    /// over `authenticator_data ‖ SHA-256(the bytes)`, touched
    Passkey {
        public_key: OperatorPublicKey,
        authenticator_data: AuthenticatorData,
        signature: PasskeySignature,
    },
}

/// A [`StateAct`] and the operator's signature over it
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStateAct {
    pub act: StateAct,
    pub proof: ActProof,
}

/// Why an act isn't one, or isn't this entry's. Never holds the reason
#[derive(Debug, thiserror::Error)]
pub enum ActError {
    #[error("a reason is needed")]
    NoReason,
    #[error(
        "the reason is {chars} characters, and at most {REASON_MAX_CHARS} fit"
    )]
    ReasonTooLong { chars: usize },
    #[error("the reason has a control character other than a line break")]
    ReasonControl,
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
    #[error("the operator's passkey was not touched")]
    NotTouched,
}

impl From<serde_json::Error> for ActError {
    fn from(_: serde_json::Error) -> Self {
        Self::Unreadable
    }
}

impl StateAct {
    /// Whether it is one: a known version and a well-formed [`Deed`]. The
    /// reason's own rules hold by construction ([`ActReason`])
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
    pub fn signing_bytes(&self) -> Zeroizing<Vec<u8>> {
        // Bounded far below `u32::MAX` by `check` and `ActReason`
        let len = |n: usize| (n as u32).to_le_bytes();
        let mut out = Zeroizing::new(ACT_SIGNING_CONTEXT.to_vec());
        out.extend_from_slice(self.agent_id.as_uuid().as_bytes());
        out.extend_from_slice(self.operator_id.as_uuid().as_bytes());
        out.extend_from_slice(&self.signed_at.to_le_bytes());
        match &self.deed {
            Deed::Erase { versions } => {
                out.push(1);
                out.extend_from_slice(&len(versions.len()));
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
        let reason = self.reason.as_str().as_bytes();
        out.extend_from_slice(&len(reason.len()));
        out.extend_from_slice(reason);
        out
    }

    /// With the operator's signature over [`signing_bytes`]. Refused where it
    /// wouldn't [`verify`](SignedStateAct::verify)
    ///
    /// [`signing_bytes`]: Self::signing_bytes
    pub fn signed(self, proof: ActProof) -> Result<SignedStateAct, ActError> {
        let signed = SignedStateAct { act: self, proof };
        signed.verify()?;
        Ok(signed)
    }
}

impl ActProof {
    /// The key it says made it
    pub fn public_key(&self) -> &OperatorPublicKey {
        match self {
            Self::Key { public_key, .. } | Self::Passkey { public_key, .. } => {
                public_key
            }
        }
    }

    /// Whether [`public_key`](Self::public_key) signed `bytes`. A P-256 key
    /// needs the `p256` feature, or it is [`VerifyError::NotBuiltIn`]
    fn verify(&self, bytes: &[u8]) -> Result<(), ActError> {
        match self {
            Self::Key {
                public_key,
                signature,
            } => {
                let signature = signature
                    .read_as(public_key.algorithm())
                    .map_err(|_| VerifyError::BadSignature)?;
                public_key.verify(bytes, &signature)?;
            }
            Self::Passkey {
                public_key,
                authenticator_data,
                signature,
            } => {
                if !authenticator_data.user_present() {
                    return Err(ActError::NotTouched);
                }
                let mut message = authenticator_data.as_bytes().to_vec();
                message.extend_from_slice(&Sha256::digest(bytes));
                verify_passkey(public_key, &message, signature)?;
            }
        }
        Ok(())
    }
}

/// A passkey's signature: raw for Ed25519, DER for P-256, where a high `s` is
/// accepted, as WebAuthn doesn't normalize it
fn verify_passkey(
    key: &OperatorPublicKey,
    message: &[u8],
    signature: &PasskeySignature,
) -> Result<(), VerifyError> {
    match key {
        OperatorPublicKey::Ed25519(_) => {
            let bytes: [u8; 64] = signature
                .as_bytes()
                .try_into()
                .map_err(|_| VerifyError::BadSignature)?;
            let signature = crate::crypto::Signature::from_bytes(&bytes);
            key.verify(message, &OperatorSignature::Ed25519(signature))
        }
        #[cfg(feature = "p256")]
        OperatorPublicKey::EcdsaP256(p256) => {
            let r_s = crate::operator_signer::ecdsa_der::ecdsa_from_der::<32>(
                signature.as_bytes(),
            )
            .ok_or(VerifyError::BadSignature)?;
            let signature = p256::ecdsa::Signature::from_slice(&r_s)
                .map_err(|_| VerifyError::BadSignature)?;
            let signature =
                crate::operator_signer::EcdsaP256Signature::from_p256(
                    &signature,
                );
            OperatorPublicKey::EcdsaP256(*p256)
                .verify(message, &OperatorSignature::EcdsaP256(signature))
        }
        #[cfg(not(feature = "p256"))]
        OperatorPublicKey::EcdsaP256(_) => Err(VerifyError::NotBuiltIn {
            algorithm: key.algorithm(),
            feature: "p256",
        }),
    }
}

impl SignedStateAct {
    /// What a tombstone seals: its canonical JSON
    pub fn plaintext(&self) -> Zeroizing<Vec<u8>> {
        let value =
            serde_json::to_value(self).expect("an act always serializes");
        Zeroizing::new(canonical_json(&value))
    }

    /// The act a tombstone's opened content holds. Its signature and its
    /// place are for [`verify`](Self::verify) and [`fits`](Self::fits)
    pub fn from_plaintext(plaintext: &[u8]) -> Result<Self, ActError> {
        Self::from_value(&serde_json::from_slice(plaintext)?)
    }

    /// [`from_plaintext`](Self::from_plaintext), from a value already parsed
    pub fn from_value(value: &serde_json::Value) -> Result<Self, ActError> {
        /// Read first, so a later version isn't called unreadable
        #[derive(Deserialize)]
        struct Tagged {
            act: Tag,
        }
        #[derive(Deserialize)]
        struct Tag {
            agora_state_act: u32,
        }
        let tag = Tagged::deserialize(value)?.act.agora_state_act;
        if tag != ACT_VERSION {
            return Err(ActError::UnknownVersion(tag));
        }
        let signed = Self::deserialize(value)?;
        signed.act.check()?;
        Ok(signed)
    }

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
    /// is returned. **Whose key it is, the caller must know**
    pub fn verify(&self) -> Result<&OperatorPublicKey, ActError> {
        self.act.check()?;
        self.proof.verify(&self.act.signing_bytes())?;
        Ok(self.proof.public_key())
    }
}

#[cfg(test)]
pub(in crate::state) mod tests;
