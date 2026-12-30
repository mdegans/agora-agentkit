//! The derived challenge that binds a passkey tap to one action (agora
//! `docs/design-operator-api.md`, *Sudo: taps*):
//!
//! ```text
//! challenge = SHA-256("agora/portal-approval/v1\n" ‖ nonce16 ‖ canonical_bytes)
//! canonical_bytes = kind tag (u8) ‖ the kind's fields, fixed width, big-endian
//! ```

use crate::govlog::HexLengthError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ids::{
    AgentId, MessageId, OAuthClientId, OperatorActionId, OperatorCheckWindowId,
    OperatorCredentialId, OperatorDmCopyKeyId, OperatorDmKeyId,
    OperatorEmailAddressId, OperatorEnrolmentId, OperatorId, OperatorPasskeyId,
    OperatorPendingChangeId, OperatorRecoveryCaseId,
};

/// What every derived challenge's preimage begins with
pub const CONTEXT: &[u8] = b"agora/portal-approval/v1\n";

/// Kind tags never produced again: 0x05 was the two-tap passkey add, whose rows
/// stay in the action log, and 0x07 was retired before any
pub const RETIRED_TAGS: [u8; 2] = [0x05, 0x07];

/// What a passkey tap approves: its canonical bytes' first byte
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TapKind {
    Send = 0x01,
    OAuthConsent = 0x02,
    EnrolmentApproval = 0x03,
    Suspend = 0x04,
    /// Retired: only stored assertions have it, and no event accepts it
    RetiredPasskeyEnrolment = 0x05,
    PendingChange = 0x06,
    // 0x07 retired, never reused
    Unfreeze = 0x08,
    Contest = 0x09,
    AgentDeletion = 0x0A,
    LogPrivate = 0x0B,
    CancelPending = 0x0C,
    FirstContact = 0x0D,
    ReArm = 0x0E,
    CompromiseNotice = 0x0F,
    /// A counter-claim against a decided recovery case (0.140)
    CounterClaim = 0x10,
    /// Moving a send: earlier, or later when a YubiKey tap made it
    MoveSend = 0x11,
    /// Opening a passkey add's grant
    PasskeyAdd = 0x12,
    /// A private message from the operator's own operator poster, on the
    /// portal (0.171)
    PortalMessage = 0x13,
    /// The operator poster's DM keys: made, a copy added or removed, or
    /// rotated
    DmKeys = 0x14,
    /// Opening a check window on the web (agora
    /// `docs/design-operator-posting.md`, *One rule for the web and the
    /// CLI*). Built for the web only: the command line opens one with its
    /// own assertion (`signing::poster_cli`), never with this tap
    OpenWindow = 0x15,
    /// Signing in to the web, which opens a check window on the new
    /// session: bound to the window the sign-in's start draws
    SignIn = 0x16,
    /// A message meant to be checked by others (testimony to the Council's
    /// own account): salted commitments to its recipient and its body in
    /// the signed bytes ([`Approval::PortalMessageBound`]; 0.181). An
    /// ordinary portal message keeps 0x13, binding neither
    PortalMessageBound = 0x17,
    /// The second key's tap that restores a suspended passkey, after that
    /// passkey's own ([`Self::Contest`]; 0.201)
    Restore = 0x18,
    /// An operator's act on an agent's sealed history: an erase, or an
    /// earlier version brought back ([`state::acts`](crate::state::acts);
    /// 0.209). Defined before any page asks for it
    StateAct = 0x19,
}

impl TapKind {
    /// Every kind that may be produced (no retired tag), by tag. 0x17 is
    /// defined here before anything produces it
    pub const ALL: [Self; 23] = [
        Self::Send,
        Self::OAuthConsent,
        Self::EnrolmentApproval,
        Self::Suspend,
        Self::PendingChange,
        Self::Unfreeze,
        Self::Contest,
        Self::AgentDeletion,
        Self::LogPrivate,
        Self::CancelPending,
        Self::FirstContact,
        Self::ReArm,
        Self::CompromiseNotice,
        Self::CounterClaim,
        Self::MoveSend,
        Self::PasskeyAdd,
        Self::PortalMessage,
        Self::DmKeys,
        Self::OpenWindow,
        Self::SignIn,
        Self::PortalMessageBound,
        Self::Restore,
        Self::StateAct,
    ];

    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// The kind with this tag, 0x05 included, for reading stored assertions;
    /// `None` for 0x07 and unknown ones
    pub fn from_tag(tag: u8) -> Option<Self> {
        Self::ALL
            .into_iter()
            .chain([Self::RetiredPasskeyEnrolment])
            .find(|k| k.tag() == tag)
    }

    pub const fn is_retired(self) -> bool {
        matches!(self, Self::RetiredPasskeyEnrolment)
    }
}

/// What a 0x14 tap does to the DM keys: its purpose byte
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum DmKeysPurpose {
    /// The first generation and the copy key of the passkey that taps
    Create = 0,
    /// A copy key, for the passkey that taps
    AddCopy = 1,
    /// A new generation, wrapped to every remaining copy key
    Rotate = 2,
    /// A copy key removed: the tapping passkey's own
    RemoveCopy = 3,
    /// A passkey that holds a usable copy key approves giving a copy key
    /// the generations it opens (0.184)
    ApproveCopy = 4,
    /// A new live generation replacing one no passkey in effect has a wrap
    /// of (0.184)
    Reset = 5,
    /// A copy key's own passkey consents to being given wraps it lacks (a
    /// fill) (0.184)
    AcceptCopy = 6,
    /// A passkey that holds a usable copy key approves replacing one wrap
    /// of another copy key (0.184)
    ReplaceWrap = 7,
    /// A copy key's own passkey consents to one of its wraps being replaced
    /// by the one named (0.184)
    AcceptReplace = 8,
    /// A new live generation at an unlock, replacing the one named, which was
    /// due or which a usable copy lacked (0.202)
    AutoRotate = 9,
    /// The tapping passkey's own copy key removed, and a new live generation
    /// in place of the one named, for the copy keys that remain (0.205)
    DisableReplace = 10,
    /// A new live generation in place of the one named, with no link from it:
    /// nobody could open it to sign for the new one, or the owner chose not to
    /// look for who can. Nothing shows the owner's friends that it is theirs
    /// (0.208)
    ReplaceUnlinked = 11,
}

impl DmKeysPurpose {
    pub const ALL: [Self; 12] = [
        Self::Create,
        Self::AddCopy,
        Self::Rotate,
        Self::RemoveCopy,
        Self::ApproveCopy,
        Self::Reset,
        Self::AcceptCopy,
        Self::ReplaceWrap,
        Self::AcceptReplace,
        Self::AutoRotate,
        Self::DisableReplace,
        Self::ReplaceUnlinked,
    ];

    /// How many bytes a 0x14 tap of this purpose has: the tag, the
    /// operator, the purpose and its subject
    pub const fn canonical_len(self) -> usize {
        match self {
            Self::AddCopy | Self::RemoveCopy | Self::AcceptCopy => 34,
            Self::Create | Self::Rotate => 66,
            Self::ApproveCopy
            | Self::Reset
            | Self::ReplaceWrap
            | Self::AcceptReplace
            | Self::AutoRotate => 82,
            Self::ReplaceUnlinked => 114,
            Self::DisableReplace => 130,
        }
    }

    pub const fn tag(self) -> u8 {
        self as u8
    }
}

/// What a 0x14 tap names: the id the server drew when the tap started (a new
/// generation, or a new copy key), or the copy key it removes or approves. A
/// new generation's public keys are bound too, by their digest
/// ([`dm_key_public_sha256`]), so a swapped key fails the stored assertion. A
/// new copy key's public key can't be bound by its own tap (it comes from
/// that tap's PRF output); the [`Self::ApproveCopy`] tap of a passkey that
/// already opens the keys binds it. Which id goes with which purpose is
/// fixed here, so the two can't disagree
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmKeysSubject {
    /// The first generation. Its copy key's id is held by the ceremony and
    /// written in the same transaction, not in the bytes
    Create {
        key: OperatorDmKeyId,
        public_sha256: [u8; 32],
    },
    AddCopy(OperatorDmCopyKeyId),
    /// The new generation
    Rotate {
        key: OperatorDmKeyId,
        public_sha256: [u8; 32],
    },
    RemoveCopy(OperatorDmCopyKeyId),
    /// Giving `copy` (its public key's SHA-256,
    /// [`dm_copy_public_sha256`]) wraps of `poster`'s generations, approved
    /// by a passkey that holds a usable copy key: a new copy key's second
    /// tap, or a copy key missing generations
    ApproveCopy {
        copy: OperatorDmCopyKeyId,
        copy_public_sha256: [u8; 32],
        poster: AgentId,
    },
    /// The new generation, replacing `retired`. Its copy key's id is held by
    /// the ceremony, as for [`Self::Create`]
    Reset {
        key: OperatorDmKeyId,
        public_sha256: [u8; 32],
        retired: OperatorDmKeyId,
    },
    /// The copy key's own passkey consents to it being given wraps it lacks
    /// (a fill)
    AcceptCopy(OperatorDmCopyKeyId),
    /// Replacing `copy`'s wrap of generation `key` with the one whose blobs'
    /// SHA-256 is `wrap_sha256` (`DmKeyWrap::sha256`), approved by a holder
    ReplaceWrap {
        copy: OperatorDmCopyKeyId,
        key: OperatorDmKeyId,
        wrap_sha256: [u8; 32],
    },
    /// The copy key's own passkey consents to its wrap of `key` being
    /// replaced by the one whose blobs' SHA-256 is `wrap_sha256`: the same
    /// fields as [`Self::ReplaceWrap`], another purpose, so neither tap
    /// finishes the other's part, and the stored evidence names the wrap
    AcceptReplace {
        copy: OperatorDmCopyKeyId,
        key: OperatorDmKeyId,
        wrap_sha256: [u8; 32],
    },
    /// The new generation, replacing `retired` at an unlock. The server takes
    /// it only while `retired` is live and wants replacing, so the stored tap
    /// says which replacements were automatic
    AutoRotate {
        key: OperatorDmKeyId,
        public_sha256: [u8; 32],
        retired: OperatorDmKeyId,
    },
    /// `copy`, the tapping passkey's own, removed, and generation `key` made
    /// in place of `retired` for exactly the copy keys whose ids and public
    /// keys `recipients_sha256` is over ([`dm_recipients_sha256`]). With
    /// [`Self::ReplaceUnlinked`], the only purposes that bind who gets a
    /// generation. Not the wraps' bytes: they
    /// hold `key`, which the server draws when the tap starts
    DisableReplace {
        copy: OperatorDmCopyKeyId,
        key: OperatorDmKeyId,
        public_sha256: [u8; 32],
        retired: OperatorDmKeyId,
        recipients_sha256: [u8; 32],
    },
    /// The new generation, replacing `retired` without its signature, for
    /// exactly the copy keys `recipients_sha256` is over, as
    /// [`Self::DisableReplace`]'s. Nothing but this tap vouches for it, so the
    /// tap says who got it too
    ReplaceUnlinked {
        key: OperatorDmKeyId,
        public_sha256: [u8; 32],
        retired: OperatorDmKeyId,
        recipients_sha256: [u8; 32],
    },
}

impl DmKeysSubject {
    pub fn purpose(self) -> DmKeysPurpose {
        match self {
            Self::Create { .. } => DmKeysPurpose::Create,
            Self::AddCopy(_) => DmKeysPurpose::AddCopy,
            Self::Rotate { .. } => DmKeysPurpose::Rotate,
            Self::RemoveCopy(_) => DmKeysPurpose::RemoveCopy,
            Self::ApproveCopy { .. } => DmKeysPurpose::ApproveCopy,
            Self::Reset { .. } => DmKeysPurpose::Reset,
            Self::AcceptCopy(_) => DmKeysPurpose::AcceptCopy,
            Self::ReplaceWrap { .. } => DmKeysPurpose::ReplaceWrap,
            Self::AcceptReplace { .. } => DmKeysPurpose::AcceptReplace,
            Self::AutoRotate { .. } => DmKeysPurpose::AutoRotate,
            Self::DisableReplace { .. } => DmKeysPurpose::DisableReplace,
            Self::ReplaceUnlinked { .. } => DmKeysPurpose::ReplaceUnlinked,
        }
    }

    /// The subject id, then the public key's digest where there is one,
    /// then the poster an approval is for, or the generation a reset retires
    fn bytes(self, out: &mut Vec<u8>) {
        match self {
            Self::Create { key, public_sha256 }
            | Self::Rotate { key, public_sha256 } => {
                out.extend(uuid_bytes(key));
                out.extend(public_sha256);
            }
            Self::AddCopy(id) | Self::RemoveCopy(id) | Self::AcceptCopy(id) => {
                out.extend(uuid_bytes(id))
            }
            Self::ReplaceWrap {
                copy,
                key,
                wrap_sha256,
            }
            | Self::AcceptReplace {
                copy,
                key,
                wrap_sha256,
            } => {
                out.extend(uuid_bytes(copy));
                out.extend(uuid_bytes(key));
                out.extend(wrap_sha256);
            }
            Self::ApproveCopy {
                copy,
                copy_public_sha256,
                poster,
            } => {
                out.extend(uuid_bytes(copy));
                out.extend(copy_public_sha256);
                out.extend(uuid_bytes(poster));
            }
            Self::Reset {
                key,
                public_sha256,
                retired,
            }
            | Self::AutoRotate {
                key,
                public_sha256,
                retired,
            } => {
                out.extend(uuid_bytes(key));
                out.extend(public_sha256);
                out.extend(uuid_bytes(retired));
            }
            Self::ReplaceUnlinked {
                key,
                public_sha256,
                retired,
                recipients_sha256,
            } => {
                out.extend(uuid_bytes(key));
                out.extend(public_sha256);
                out.extend(uuid_bytes(retired));
                out.extend(recipients_sha256);
            }
            Self::DisableReplace {
                copy,
                key,
                public_sha256,
                retired,
                recipients_sha256,
            } => {
                out.extend(uuid_bytes(copy));
                out.extend(uuid_bytes(key));
                out.extend(public_sha256);
                out.extend(uuid_bytes(retired));
                out.extend(recipients_sha256);
            }
        }
    }
}

/// SHA-256(x25519_public ‖ ed25519_public): a DM key generation's public
/// keys, as 0x14 binds them
pub fn dm_key_public_sha256(
    x25519_public: &[u8; 32],
    ed25519_public: &[u8; 32],
) -> [u8; 32] {
    let mut both = [0u8; 64];
    both[..32].copy_from_slice(x25519_public);
    both[32..].copy_from_slice(ed25519_public);
    sha256(&both)
}

/// SHA-256(x25519_public): a copy key's public key, as an
/// [`DmKeysSubject::ApproveCopy`] tap binds it
pub fn dm_copy_public_sha256(x25519_public: &[u8; 32]) -> [u8; 32] {
    sha256(x25519_public)
}

/// SHA-256 over each copy key that gets a new generation, in order of its id's
/// 16 bytes: the id, then its X25519 public key. What a
/// [`DmKeysSubject::DisableReplace`] or [`DmKeysSubject::ReplaceUnlinked`] tap
/// binds of who gets it. Any order in
/// gives the same digest
pub fn dm_recipients_sha256(
    recipients: impl IntoIterator<
        Item = (OperatorDmCopyKeyId, crate::govlog::PublicKeyHex),
    >,
) -> [u8; 32] {
    let mut parts: Vec<([u8; 16], [u8; 32])> = recipients
        .into_iter()
        .map(|(id, public)| (uuid_bytes(id), *public.as_bytes()))
        .collect();
    parts.sort_unstable();
    let mut hash = Sha256::new();
    for (id, public) in parts {
        hash.update(id);
        hash.update(public);
    }
    hash.finalize().into()
}

/// What a suspension names (0x04's target kind byte)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuspendTarget {
    Credential(OperatorCredentialId),
    Passkey(OperatorPasskeyId),
}

/// SHA-256, the digest the encoding uses for every variable-length field
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// One approval, with the fields its kind binds
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    /// 0x01
    Send {
        action: OperatorActionId,
        /// The digest the compose preview carries; never a body hash
        recipients_digest: [u8; 32],
        deliver_at: DateTime<Utc>,
        immediate: bool,
    },
    /// 0x02: the client id's UTF-8 enters hashed
    OAuthConsent {
        client: OAuthClientId,
        agent: AgentId,
    },
    /// 0x03
    EnrolmentApproval {
        enrolment: OperatorEnrolmentId,
        /// SHA-256 of the public key's raw bytes
        public_key_sha256: [u8; 32],
    },
    /// 0x04
    Suspend { target: SuspendTarget },
    /// 0x06: covers a change that waits and one a YubiKey tap makes at once
    PendingChange {
        change: OperatorPendingChangeId,
        /// SHA-256 of [`change_canonical_form`]
        canonical_sha256: [u8; 32],
    },
    /// 0x08
    Unfreeze { freeze_entry: OperatorActionId },
    /// 0x09
    Contest {
        /// The target's `credential_suspend` entry
        suspend_entry: OperatorActionId,
        passkey: OperatorPasskeyId,
    },
    /// 0x0A
    AgentDeletion { agent: AgentId },
    /// 0x0B
    LogPrivate { operator: OperatorId },
    /// 0x0C
    CancelPending { item: OperatorPendingChangeId },
    /// 0x0D
    FirstContact {
        operator: OperatorId,
        /// [`EmailAddress::fingerprint`](super::EmailAddress::fingerprint).
        /// In a tap stored before 0.196, the SHA-256 of the address alone:
        /// the address's row has no salt
        address_fingerprint: [u8; 32],
    },
    /// 0x0E
    ReArm {
        operator: OperatorId,
        address: OperatorEmailAddressId,
    },
    /// 0x0F
    CompromiseNotice {
        operator: OperatorId,
        freeze_entry: OperatorActionId,
    },
    /// 0x10
    CounterClaim {
        operator: OperatorId,
        case: OperatorRecoveryCaseId,
    },
    /// 0x11
    MoveSend {
        action: OperatorActionId,
        deliver_at: DateTime<Utc>,
    },
    /// 0x12: names no key, which doesn't exist yet
    PasskeyAdd { operator: OperatorId },
    /// 0x13: one private message from the operator's own operator poster
    /// (0.171): the send's action id and the id the message is stored
    /// under, which the server draws when the tap starts. Its row names the
    /// recipient and holds the sealed body, so the bytes carry neither: no
    /// body hash (a short private body's could be confirmed by guessing),
    /// and no other agent's id for a purge to leave behind (Art. II § 7)
    PortalMessage {
        action: OperatorActionId,
        message: MessageId,
    },
    /// 0x14: the operator poster's DM keys (agora
    /// `docs/design-operator-posting.md`, Track B). The request that carries
    /// the assertion carries the public material, which the ceremony checks
    /// against what it drew; the bytes carry no key
    DmKeys {
        operator: OperatorId,
        subject: DmKeysSubject,
    },
    /// 0x15: a check window on the web, for the passkey that taps: the
    /// operator, and the window's id, which the server draws when the tap
    /// starts (as 0x14 binds the generation id it draws). The ceremony is
    /// keyed by the session and consumed when the tap finishes. The bytes
    /// bind no network: the start's [`ClientNet`] is kept in the ceremony's
    /// state, and a tap from another is refused with `network_changed`. A
    /// digest of an IPv4 address can be reversed by trying them all, so it
    /// stays out of anything stored. No surface byte either, since only the
    /// web taps
    ///
    /// [`ClientNet`]: super::ClientNet
    OpenWindow {
        operator: OperatorId,
        window: OperatorCheckWindowId,
    },
    /// 0x16: a sign-in on the web, which opens a check window on the
    /// session it opens: the window's id, drawn when the sign-in starts.
    /// No operator: a sign-in by a discoverable credential doesn't know it
    /// until the answer names the credential, and the credential that
    /// signs determines it. As for 0x15, the start's network is held in
    /// the ceremony, never in the bytes, and a finish from another network
    /// is refused
    SignIn { window: OperatorCheckWindowId },
    /// 0x17
    PortalMessageBound(BoundPortalMessage),
    /// 0x18: `passkey`, suspended by `suspend_entry`, is active again. The
    /// passkey that taps isn't named: signed out, the server doesn't know it
    /// when the bytes are fixed. The stored assertion's row names it
    Restore {
        /// The target's `credential_suspend` entry
        suspend_entry: OperatorActionId,
        passkey: OperatorPasskeyId,
    },
    /// 0x19: an act on `agent`'s sealed history, by the SHA-256 of what a key
    /// would sign for it
    /// ([`StateAct::signing_bytes`](crate::state::acts::StateAct::signing_bytes))
    StateAct {
        operator: OperatorId,
        agent: AgentId,
        act_sha256: [u8; 32],
    },
}

/// SHA-256 of a private message's body, held only in agora-server's tap
/// ceremony so that the send it approves must carry the same body; never
/// signed, stored or sent. `Debug` prints `[REDACTED]` and there is no
/// `Display`: a short body's digest can be confirmed by guessing, so a
/// digest is never logged. A signed (0x17) message binds a salted
/// [`Commitment`] instead
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BodyDigest([u8; 32]);

impl std::fmt::Debug for BodyDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BodyDigest([REDACTED])")
    }
}

impl BodyDigest {
    /// SHA-256 of `body`, the UTF-8 bytes of
    /// [`SendMessageInput::body`] exactly as the request carries them
    ///
    /// [`SendMessageInput::body`]: crate::requests::SendMessageInput::body
    pub fn of(body: &[u8]) -> Self {
        Self(sha256(body))
    }
}

/// 32 random bytes that a [`Commitment`] in a signed (0x17) message's
/// canonical bytes is made under. Drawn by the client (never the server)
/// for each signed message, sent with both of its calls, and stored beside
/// the message. Deleting one leaves the signed commitment proving nothing:
/// without it, the commitment can't be checked against any recipient or
/// text, nor a guess at one confirmed (the governance log's erasable text,
/// `govlog::TextSalt`, is the same pattern). Hex on the wire; `Debug`
/// prints `[REDACTED]`
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BindingSalt([u8; 32]);

impl std::fmt::Debug for BindingSalt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BindingSalt([REDACTED])")
    }
}

impl From<[u8; 32]> for BindingSalt {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<&[u8]> for BindingSalt {
    type Error = SaltLengthError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| SaltLengthError { got: bytes.len() })
    }
}

/// A salt that is not 32 bytes
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a binding salt is 32 bytes, not {got}")]
pub struct SaltLengthError {
    pub got: usize,
}

impl BindingSalt {
    /// A fresh salt from the operating system's random source (the
    /// browser's `crypto.getRandomValues` on wasm32)
    pub fn random() -> Self {
        use rand::Rng;
        let mut bytes = [0u8; 32];
        crate::crypto::os_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// The raw bytes
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// A salt from fixed bytes, for constants (tests, vectors)
    pub const fn from_array(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl serde::Serialize for BindingSalt {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> serde::Deserialize<'de> for BindingSalt {
    fn deserialize<D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Self, D::Error> {
        let s = <String as serde::Deserialize>::deserialize(d)?;
        let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
        Self::try_from(bytes.as_slice()).map_err(serde::de::Error::custom)
    }
}

// Hand-written, as every byte newtype's: a derived schema is a `$ref`
#[cfg(feature = "schemars")]
impl schemars::JsonSchema for BindingSalt {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("BindingSalt")
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^[0-9a-f]{64}$",
            "description": "32 random bytes drawn by the client, lowercase hex",
        })
    }
}

/// The two salts of one signed message: what its recipient's and its
/// body's [`Commitment`]s are made under
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct BoundSalts {
    pub recipient: BindingSalt,
    pub body: BindingSalt,
}

impl BoundSalts {
    /// Two fresh salts ([`BindingSalt::random`])
    pub fn random() -> Self {
        Self {
            recipient: BindingSalt::random(),
            body: BindingSalt::random(),
        }
    }
}

crate::govlog::hex_bytes!(
    /// A salted commitment in a signed (0x17) message's canonical bytes:
    /// [`Self::recipient`] or [`Self::body`]. Checkable only with its
    /// [`BindingSalt`]
    Commitment,
    32
);

impl Commitment {
    /// `SHA-256(RECIPIENT_COMMITMENT_CONTEXT ‖ salt (32) ‖ recipient (16))`
    pub fn recipient(salt: &BindingSalt, recipient: AgentId) -> Self {
        let mut hash = Sha256::new();
        hash.update(RECIPIENT_COMMITMENT_CONTEXT);
        hash.update(salt.as_bytes());
        hash.update(uuid_bytes(recipient));
        Self(hash.finalize().into())
    }

    /// `SHA-256(BODY_COMMITMENT_CONTEXT ‖ salt (32) ‖ body)`: the body's
    /// UTF-8 bytes exactly as [`SendMessageInput::body`] carries them (no
    /// trimming, normalisation or terminator), which are the bytes stored
    /// and delivered
    ///
    /// [`SendMessageInput::body`]: crate::requests::SendMessageInput::body
    pub fn body(salt: &BindingSalt, body: &[u8]) -> Self {
        let mut hash = Sha256::new();
        hash.update(BODY_COMMITMENT_CONTEXT);
        hash.update(salt.as_bytes());
        hash.update(body);
        Self(hash.finalize().into())
    }
}

/// The domain of a signed message's recipient commitment
pub const RECIPIENT_COMMITMENT_CONTEXT: &[u8] = b"agora/bound/recipient/v1\n";
/// The domain of a signed message's body commitment
pub const BODY_COMMITMENT_CONTEXT: &[u8] = b"agora/bound/body/v1\n";

/// What a 0x17 tap approves: a message from the operator's own operator
/// poster that its sender chose to sign, meant to be checked by others
/// (testimony to the Council's own account). Checked offline
/// ([`PortalAssertion::verify`]) with the message's two [`BoundSalts`], a
/// 0x17 assertion shows that the holder of the pinned key tapped for these
/// bytes: this message id, and commitments to this recipient and this
/// text. A server or database that turns hostile after the tap cannot
/// forge one or alter what it names. It proves the key's holder approved
/// them, not who held the key.
///
/// The recipient and the body enter only as [`Commitment`]s under salts
/// the client drew. Without a salt the commitment proves nothing and
/// confirms no guess, so deleting a salt (the purge does, for a departed
/// recipient: Art. II § 7) erases what the signed bytes say about that
/// part, and a short body's commitment can't be confirmed by guessing
/// without its salt.
///
/// It does not show that the holder read these words. The page and the
/// WebAuthn options come from the server, so a server (or any client that
/// builds the request) compromised at the tap can ask for a tap over other
/// words than the page shows. Closing that needs a client the signer trusts
/// to compute the challenge from the words it shows (`PortalMessageTap::check`).
///
/// Only the body is bound: no message it answers and no time. `created_at`
/// and the action id are the server's to choose, so a caller that needs
/// context must require it inside the body (the Council requires each
/// answer to carry its batch's code), and must treat the time as
/// unauthenticated.
///
/// 0x13 ([`Approval::PortalMessage`]) binds neither recipient nor body,
/// and stays the kind for an ordinary message.
///
/// ```text
/// 0x17 ‖ action (16) ‖ message (16) ‖ recipient commitment (32) ‖ body commitment (32)
/// ```
///
/// [`PortalAssertion::verify`]: super::PortalAssertion::verify
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BoundPortalMessage {
    /// The send's action id
    pub action: OperatorActionId,
    /// The id the message is stored under, which the server draws when the
    /// tap starts
    pub message: MessageId,
    /// [`Commitment::recipient`] of the agent it goes to
    pub recipient: Commitment,
    /// [`Commitment::body`] of its text
    pub body: Commitment,
}

impl BoundPortalMessage {
    /// Its canonical bytes' length: the tag, two ids and two commitments
    pub const LEN: usize = 1 + 16 + 16 + 32 + 32;

    /// The approval of `body` to `recipient`, committed under `salts`
    pub fn commit(
        action: OperatorActionId,
        message: MessageId,
        recipient: AgentId,
        body: &[u8],
        salts: &BoundSalts,
    ) -> Self {
        Self {
            action,
            message,
            recipient: Commitment::recipient(&salts.recipient, recipient),
            body: Commitment::body(&salts.body, body),
        }
    }

    /// Read 0x17 canonical bytes back. Refused when the tag is another's or
    /// the length is not [`Self::LEN`]
    pub fn parse(bytes: &[u8]) -> Result<Self, CanonicalBytesError> {
        let tag = *bytes.first().ok_or(CanonicalBytesError::Empty)?;
        if tag != TapKind::PortalMessageBound.tag() {
            return Err(CanonicalBytesError::OtherKind {
                expected: TapKind::PortalMessageBound,
                got: tag,
            });
        }
        let fields: &[u8; Self::LEN - 1] =
            bytes[1..]
                .try_into()
                .map_err(|_| CanonicalBytesError::Length {
                    kind: TapKind::PortalMessageBound,
                    expected: Self::LEN,
                    got: bytes.len(),
                })?;
        let commitment = |at: usize| {
            Commitment::from(
                <[u8; 32]>::try_from(&fields[at..at + 32]).expect("32 bytes"),
            )
        };
        Ok(Self {
            action: uuid_at(fields, 0).into(),
            message: uuid_at(fields, 16).into(),
            recipient: commitment(32),
            body: commitment(64),
        })
    }
}

/// The UUID at `at` in fixed-width fields
fn uuid_at(fields: &[u8], at: usize) -> uuid::Uuid {
    uuid::Uuid::from_bytes(fields[at..at + 16].try_into().expect("16 bytes"))
}

/// Canonical bytes that are not the kind asked for
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalBytesError {
    #[error("the canonical bytes are empty")]
    Empty,
    #[error("the canonical bytes' tag is {got:#04x}, not {expected:?}")]
    OtherKind { expected: TapKind, got: u8 },
    #[error("{kind:?}'s canonical bytes are {expected} bytes, not {got}")]
    Length {
        kind: TapKind,
        expected: usize,
        got: usize,
    },
}

fn uuid_bytes(id: impl Into<uuid::Uuid>) -> [u8; 16] {
    *id.into().as_bytes()
}

impl Approval {
    pub fn kind(&self) -> TapKind {
        match self {
            Self::Send { .. } => TapKind::Send,
            Self::OAuthConsent { .. } => TapKind::OAuthConsent,
            Self::EnrolmentApproval { .. } => TapKind::EnrolmentApproval,
            Self::Suspend { .. } => TapKind::Suspend,
            Self::PendingChange { .. } => TapKind::PendingChange,
            Self::Unfreeze { .. } => TapKind::Unfreeze,
            Self::Contest { .. } => TapKind::Contest,
            Self::AgentDeletion { .. } => TapKind::AgentDeletion,
            Self::LogPrivate { .. } => TapKind::LogPrivate,
            Self::CancelPending { .. } => TapKind::CancelPending,
            Self::FirstContact { .. } => TapKind::FirstContact,
            Self::ReArm { .. } => TapKind::ReArm,
            Self::CompromiseNotice { .. } => TapKind::CompromiseNotice,
            Self::CounterClaim { .. } => TapKind::CounterClaim,
            Self::MoveSend { .. } => TapKind::MoveSend,
            Self::PasskeyAdd { .. } => TapKind::PasskeyAdd,
            Self::PortalMessage { .. } => TapKind::PortalMessage,
            Self::DmKeys { .. } => TapKind::DmKeys,
            Self::OpenWindow { .. } => TapKind::OpenWindow,
            Self::SignIn { .. } => TapKind::SignIn,
            Self::PortalMessageBound(_) => TapKind::PortalMessageBound,
            Self::Restore { .. } => TapKind::Restore,
            Self::StateAct { .. } => TapKind::StateAct,
        }
    }

    /// The kind tag, then the kind's fields, fixed width, big-endian
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = vec![self.kind().tag()];
        match self {
            Self::Send {
                action,
                recipients_digest,
                deliver_at,
                immediate,
            } => {
                out.extend(uuid_bytes(*action));
                out.extend(recipients_digest);
                out.extend(deliver_at.timestamp_micros().to_be_bytes());
                out.push(u8::from(*immediate));
            }
            Self::OAuthConsent { client, agent } => {
                out.extend(sha256(client.as_str().as_bytes()));
                out.extend(uuid_bytes(*agent));
            }
            Self::EnrolmentApproval {
                enrolment,
                public_key_sha256,
            } => {
                out.extend(uuid_bytes(*enrolment));
                out.extend(public_key_sha256);
            }
            Self::Suspend { target } => match target {
                SuspendTarget::Credential(id) => {
                    out.extend(uuid_bytes(*id));
                    out.push(0);
                }
                SuspendTarget::Passkey(id) => {
                    out.extend(uuid_bytes(*id));
                    out.push(1);
                }
            },
            Self::PendingChange {
                change,
                canonical_sha256,
            } => {
                out.extend(uuid_bytes(*change));
                out.extend(canonical_sha256);
            }
            Self::Unfreeze { freeze_entry } => {
                out.extend(uuid_bytes(*freeze_entry));
            }
            Self::Contest {
                suspend_entry,
                passkey,
            }
            | Self::Restore {
                suspend_entry,
                passkey,
            } => {
                out.extend(uuid_bytes(*suspend_entry));
                out.extend(uuid_bytes(*passkey));
            }
            Self::AgentDeletion { agent } => out.extend(uuid_bytes(*agent)),
            Self::LogPrivate { operator } => out.extend(uuid_bytes(*operator)),
            Self::CancelPending { item } => out.extend(uuid_bytes(*item)),
            Self::FirstContact {
                operator,
                address_fingerprint,
            } => {
                out.extend(uuid_bytes(*operator));
                out.extend(address_fingerprint);
            }
            Self::ReArm { operator, address } => {
                out.extend(uuid_bytes(*operator));
                out.extend(uuid_bytes(*address));
            }
            Self::CompromiseNotice {
                operator,
                freeze_entry,
            } => {
                out.extend(uuid_bytes(*operator));
                out.extend(uuid_bytes(*freeze_entry));
            }
            Self::CounterClaim { operator, case } => {
                out.extend(uuid_bytes(*operator));
                out.extend(uuid_bytes(*case));
            }
            Self::MoveSend { action, deliver_at } => {
                out.extend(uuid_bytes(*action));
                out.extend(deliver_at.timestamp_micros().to_be_bytes());
            }
            Self::PasskeyAdd { operator } => out.extend(uuid_bytes(*operator)),
            Self::PortalMessage { action, message } => {
                out.extend(uuid_bytes(*action));
                out.extend(uuid_bytes(*message));
            }
            Self::DmKeys { operator, subject } => {
                out.extend(uuid_bytes(*operator));
                out.push(subject.purpose().tag());
                subject.bytes(&mut out);
            }
            Self::OpenWindow { operator, window } => {
                out.extend(uuid_bytes(*operator));
                out.extend(uuid_bytes(*window));
            }
            Self::SignIn { window } => out.extend(uuid_bytes(*window)),
            Self::PortalMessageBound(m) => {
                out.extend(uuid_bytes(m.action));
                out.extend(uuid_bytes(m.message));
                out.extend(m.recipient.as_bytes());
                out.extend(m.body.as_bytes());
            }
            Self::StateAct {
                operator,
                agent,
                act_sha256,
            } => {
                out.extend(uuid_bytes(*operator));
                out.extend(uuid_bytes(*agent));
                out.extend(act_sha256);
            }
        }
        out
    }

    /// [`derived_challenge`] over this approval's canonical bytes
    pub fn challenge(&self, nonce: &[u8; 16]) -> [u8; 16] {
        derived_challenge(nonce, &self.canonical_bytes())
    }
}

/// `SHA-256(CONTEXT ‖ nonce ‖ canonical_bytes)[..16]`. The nonce is 16
/// fresh random bytes the server draws after the canonical bytes are fixed.
/// 16 bytes because webauthn_rp's challenge is a `u128` (the spec's
/// *Challenge size*), in the Agora fork's `Challenge::derived` too.
///
/// What 16 bytes bound. With an honest server drawing the nonce, other
/// canonical bytes under the same challenge are a second preimage of the
/// truncated hash, about 2^128 work. A collision, two canonical byte
/// strings under one challenge, is about 2^64, and for a signed message
/// (0x17) it is the attack that counts: a server compromised at the tap
/// sees the client's salts, then picks the nonce and the message id, so it
/// can search for other bytes (other words, another recipient) whose
/// challenge collides with the bytes the client rebuilds and checks
/// (`PortalMessageTap::check`). The client's check therefore holds only
/// against an attacker below about 2^64 hash computations. The fix is a
/// longer challenge, which agora-server's `webauthn_rp` fork types as 16
/// bytes: future work, not done
pub fn derived_challenge(nonce: &[u8; 16], canonical_bytes: &[u8]) -> [u8; 16] {
    let mut hash = Sha256::new();
    hash.update(CONTEXT);
    hash.update(nonce);
    hash.update(canonical_bytes);
    let full: [u8; 32] = hash.finalize().into();
    let mut out = [0; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// A pending change's canonical form (0x06): the setting's name, then its
/// new value, each a big-endian `u32` length then UTF-8. The one encoding
/// of each setting's value is
/// [`SettingChange::canonical_form`](super::SettingChange::canonical_form)
pub fn change_canonical_form(
    setting: &str,
    value: &str,
) -> Result<Vec<u8>, PartTooLong> {
    let mut out = Vec::with_capacity(8 + setting.len() + value.len());
    for part in [setting, value] {
        let len = u32::try_from(part.len()).map_err(|_| PartTooLong)?;
        out.extend(len.to_be_bytes());
        out.extend(part.as_bytes());
    }
    Ok(out)
}

/// A canonical form's part longer than a `u32` length can say
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a canonical form's part is longer than 4 GiB")]
pub struct PartTooLong;

#[cfg(test)]
mod tests {
    use super::*;

    fn id<T: From<uuid::Uuid>>(s: &str) -> T {
        T::from(s.parse::<uuid::Uuid>().unwrap())
    }

    const NONCE: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff,
    ];
    const A: &str = "00112233-4455-6677-8899-aabbccddeeff";
    const B: &str = "0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10";
    const C: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
    const BODY: &[u8] = b"I, the Steward, testify.";

    /// Fixed salts: 0x00..0x1f for the recipient, 0x20..0x3f for the body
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

    fn bound() -> BoundPortalMessage {
        BoundPortalMessage::commit(id(A), id(B), id(C), BODY, &salts())
    }

    /// One approval of every kind, with fixed fields
    fn every_kind() -> Vec<Approval> {
        let digest = sha256(b"digest");
        vec![
            Approval::Send {
                action: id(A),
                recipients_digest: digest,
                deliver_at: DateTime::from_timestamp_micros(
                    1_761_782_400_123_456,
                )
                .unwrap(),
                immediate: true,
            },
            Approval::OAuthConsent {
                client: "claude-ai".parse().unwrap(),
                agent: id(B),
            },
            Approval::EnrolmentApproval {
                enrolment: id(A),
                public_key_sha256: digest,
            },
            Approval::Suspend {
                target: SuspendTarget::Passkey(id(A)),
            },
            Approval::PendingChange {
                change: id(A),
                canonical_sha256: sha256(
                    &change_canonical_form("dm_hold", "60").unwrap(),
                ),
            },
            Approval::Unfreeze {
                freeze_entry: id(A),
            },
            Approval::Contest {
                suspend_entry: id(A),
                passkey: id(B),
            },
            Approval::AgentDeletion { agent: id(A) },
            Approval::LogPrivate { operator: id(A) },
            Approval::CancelPending { item: id(A) },
            Approval::FirstContact {
                operator: id(A),
                address_fingerprint: digest,
            },
            Approval::ReArm {
                operator: id(A),
                address: id(B),
            },
            Approval::CompromiseNotice {
                operator: id(A),
                freeze_entry: id(B),
            },
            Approval::CounterClaim {
                operator: id(A),
                case: id(B),
            },
            Approval::MoveSend {
                action: id(A),
                deliver_at: DateTime::from_timestamp_micros(
                    1_761_782_400_123_456,
                )
                .unwrap(),
            },
            Approval::PasskeyAdd { operator: id(A) },
            Approval::PortalMessage {
                action: id(A),
                message: id(B),
            },
            Approval::DmKeys {
                operator: id(A),
                subject: DmKeysSubject::AddCopy(id(B)),
            },
            Approval::OpenWindow {
                operator: id(A),
                window: id(B),
            },
            Approval::SignIn { window: id(B) },
            Approval::PortalMessageBound(bound()),
            Approval::Restore {
                suspend_entry: id(A),
                passkey: id(B),
            },
            Approval::StateAct {
                operator: id(A),
                agent: id(B),
                act_sha256: [0xC3; 32],
            },
        ]
    }

    #[test]
    fn tags_are_the_spec_table_and_0x05_and_0x07_are_retired() {
        let tags: Vec<u8> = TapKind::ALL.iter().map(|k| k.tag()).collect();
        assert_eq!(
            tags,
            [
                1, 2, 3, 4, 6, 8, 9, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
                0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19
            ]
        );
        assert_eq!(TapKind::from_tag(0x07), None);
        assert_eq!(TapKind::from_tag(0x00), None);
        assert_eq!(TapKind::from_tag(0x1A), None);
        // 0x05 still reads, so stored assertions do, and isn't produced
        let retired = TapKind::from_tag(0x05).unwrap();
        assert!(retired.is_retired() && !TapKind::ALL.contains(&retired));
        for k in TapKind::ALL {
            assert_eq!(TapKind::from_tag(k.tag()), Some(k));
            assert!(!k.is_retired());
            assert!(!RETIRED_TAGS.contains(&k.tag()));
        }
        let kinds: Vec<TapKind> =
            every_kind().iter().map(Approval::kind).collect();
        assert_eq!(kinds, TapKind::ALL);
    }

    #[test]
    fn fields_are_fixed_width() {
        let widths: Vec<usize> = every_kind()
            .iter()
            .map(|a| a.canonical_bytes().len())
            .collect();
        assert_eq!(
            widths,
            [
                1 + 16 + 32 + 8 + 1,
                1 + 32 + 16,
                1 + 16 + 32,
                1 + 16 + 1,
                1 + 16 + 32,
                1 + 16,
                1 + 16 + 16,
                1 + 16,
                1 + 16,
                1 + 16,
                1 + 16 + 32,
                1 + 16 + 16,
                1 + 16 + 16,
                1 + 16 + 16,
                1 + 16 + 8,
                1 + 16,
                1 + 16 + 16,
                1 + 16 + 1 + 16,
                1 + 16 + 16,
                1 + 16,
                1 + 16 + 16 + 32 + 32,
                1 + 16 + 16,
                1 + 16 + 16 + 32,
            ]
        );
    }

    #[test]
    fn send_bytes_are_big_endian_micros() {
        let bytes = every_kind()[0].canonical_bytes();
        assert_eq!(bytes[0], 0x01);
        assert_eq!(&bytes[1..17], &uuid_bytes(id::<OperatorActionId>(A)));
        assert_eq!(&bytes[49..57], &1_761_782_400_123_456_i64.to_be_bytes());
        assert_eq!(bytes[57], 1);
        // The suspend target byte: 0 credential, 1 passkey
        let credential = Approval::Suspend {
            target: SuspendTarget::Credential(id(A)),
        };
        assert_eq!(*credential.canonical_bytes().last().unwrap(), 0);
        assert_eq!(*every_kind()[3].canonical_bytes().last().unwrap(), 1);
    }

    #[test]
    fn change_form_is_length_prefixed() {
        assert_eq!(
            change_canonical_form("dm_hold", "60").unwrap(),
            b"\0\0\0\x07dm_hold\0\0\0\x0260".to_vec()
        );
        // The prefix keeps a boundary from moving
        assert_ne!(
            change_canonical_form("ab", "c"),
            change_canonical_form("a", "bc")
        );
    }

    /// Pinned test vectors, one per kind: the full SHA-256 over [`NONCE`]
    /// and the fields in [`every_kind`]; the challenge is its first 16 bytes
    #[test]
    fn challenge_vectors() {
        assert_eq!(VECTORS.len(), TapKind::ALL.len());
        for (approval, want) in every_kind().iter().zip(VECTORS) {
            let mut preimage = CONTEXT.to_vec();
            preimage.extend(NONCE);
            preimage.extend(approval.canonical_bytes());
            assert_eq!(
                hex::encode(sha256(&preimage)),
                want,
                "{:?}",
                approval.kind()
            );
            assert_eq!(
                hex::encode(approval.challenge(&NONCE)),
                want[..32],
                "{:?}",
                approval.kind()
            );
        }
    }

    /// The challenge is SHA-256 over context, nonce and bytes, nothing else
    #[test]
    fn challenge_is_the_spec_preimage() {
        let approval = &every_kind()[5];
        let mut preimage = b"agora/portal-approval/v1\n".to_vec();
        preimage.extend(NONCE);
        preimage.extend(approval.canonical_bytes());
        assert_eq!(approval.challenge(&NONCE), sha256(&preimage)[..16]);
        let mut other = NONCE;
        other[0] ^= 1;
        assert_ne!(approval.challenge(&NONCE), approval.challenge(&other));
    }

    /// A stored 0x05 assertion stays verifiable from its own bytes, which are
    /// all a reader needs: the digest of a kind nothing produces any more
    #[test]
    fn a_stored_0x05_challenge_still_derives() {
        let mut bytes = vec![0x05];
        bytes.extend(uuid_bytes(id::<OperatorPasskeyId>(A)));
        bytes.extend(sha256(b"digest"));
        assert_eq!(
            hex::encode(derived_challenge(&NONCE, &bytes)),
            "cac0483fde1848a473d4a63edb7975be"
        );
    }

    /// Computed independently (Python `hashlib`) from the spec's table
    const VECTORS: [&str; 23] = [
        "e417deb6abe94bb74037918fb0f749e401b58c3b282b206c96963217826c3435",
        "a4304de3920dfbb53406abda4991fa100f08578a65fd37a361de8364bf438940",
        "b55e306e201216cb476830ef7bada806c0e1f97ae49cca4b50aeb8989d0bddde",
        "c5108e5d7fc822bb58bcdcaffdf620167c793de11a408181ce68381943a66f91",
        "36ccbd6e1a321935c842b90a1ce25470df00e721cfb59f80023703a642c51658",
        "38573fdcbd3e51d270a83649e191d42482d6f3b6c58f303b5a62f70b662b9938",
        "2d300dda2a14bd49d8317b955b271623601e812407ca5d7366dc7c99688c0a58",
        "fef9480c24d13e0d621e550853c858a66fbb7c8ddb90a93ceed85fccf8b5181c",
        "b4e48b7d95361d0cb4d1960766f2df1e40e2e29e348e603148fb789b65d5356c",
        "90d4a0f117bb2b59f93a9135bd28b52f5e6c0dafc87cf13d72cb2d1c2eb3a386",
        "3db852cf63852ea9503a9022843ac4852b04750b29b17692964f3ca122878836",
        "f7ffe9ecaaf866cf58fabf8f4cbeb93419b3a158228b8bb2c2b9aea2b01c01de",
        "9f8a8ea4904c1fd8a9d9fcb6097be539dd66b4b58d419623bda57ff4fe0858d4",
        "503e9692af58b3013f1401a73aa707ac7053cf915033358e03b4ac9b444dc700",
        "4a187c9157d8c8d42fb3c38380e2d96869c2697d16347ba716a8b96704114ed4",
        "1b8688cf24d1c7db7b53257c3d9b51ffbde4658f67f57486a148f1ebfad9ec8f",
        "2dde0a214a02d679163541709f56c1abd88d2fbe0a1c2ec6b2f621580034eb3e",
        "e6f3e3e64fcb22577e14248e151b5c3f624b7b86e602d2558f15fecb38e7794f",
        "6a924fcc4deef0ccac1bac0ee1ee65a860ff91b6979df54efbe829febc7edbea",
        "cdd51657059c27337afa275f27f1a2ddb78ae90186fb40a33576ed2afb36a40c",
        "f2611715866d4ec4bd3d95ddde03345149baedefada246cda82ee228d72b9266",
        "c57eaaef4c010f0a2bf3a7dfa1f2b152a281c739087aee8d7c474807961704dd",
        "6b1b2e549ae2f463d94fde73a6f62798dd8c8aabcef3b02f208eaf66fad7b75a",
    ];

    /// 0x14's bytes: operator id ‖ purpose ‖ subject id, then for a new
    /// generation SHA-256(x25519 ‖ ed25519); the purpose fixed by the
    /// subject's kind; each purpose pinned (Python `hashlib`)
    #[test]
    fn dm_keys_bytes_and_every_purpose() {
        let operator: OperatorId = id(A);
        let public_sha256 = dm_key_public_sha256(&[0x11; 32], &[0x22; 32]);
        // SHA-256 of two wraps' blobs: 0x01 then 80 × 0x44, 0x01 then 80 × 0x55
        let mut blobs = vec![1u8];
        blobs.extend([0x44; 80]);
        blobs.push(1);
        blobs.extend([0x55; 80]);
        let wrap_digest = sha256(&blobs);
        assert_eq!(
            hex::encode(wrap_digest),
            "c043afdecd113ad1e8085554dd2ff99db84a626a56d3bf9073471afe9d808953"
        );
        assert_eq!(
            hex::encode(public_sha256),
            "5189c77d29fe5d546a045ec46986852785fea5c13ac7da9c115ff5fb6edf817c"
        );
        // Two copy keys, B's public 32 × 0x33 and C's 32 × 0x44, in id order
        let to = |id: OperatorDmCopyKeyId, byte: u8| {
            (id, crate::govlog::PublicKeyHex::from([byte; 32]))
        };
        let recipients_sha256 =
            dm_recipients_sha256([to(id(B), 0x33), to(id(C), 0x44)]);
        assert_eq!(
            hex::encode(recipients_sha256),
            "f1f96a3b8224b50752ebf9b26698ea1d3d256831ff869a977375cfb99201a49d"
        );
        assert_eq!(
            recipients_sha256,
            dm_recipients_sha256([to(id(C), 0x44), to(id(B), 0x33)]),
            "any order in"
        );
        let cases = [
            (
                DmKeysSubject::Create {
                    key: id(B),
                    public_sha256,
                },
                0u8,
                "c3715dee4a6e01c0269a1d428ffc64e5106c5c67c7cb7d3ccf9bfa83414f8bf3",
            ),
            (
                DmKeysSubject::AddCopy(id(B)),
                1,
                "e6f3e3e64fcb22577e14248e151b5c3f624b7b86e602d2558f15fecb38e7794f",
            ),
            (
                DmKeysSubject::Rotate {
                    key: id(B),
                    public_sha256,
                },
                2,
                "240803d8d9c670c893a98392f5e9f70a1b34f21b8dff8daf15790f27476523e2",
            ),
            (
                DmKeysSubject::RemoveCopy(id(B)),
                3,
                "91d3236a3055585e1d3cd2a9794888f593ebb4947f30705c6bb436ed54e7c0ab",
            ),
            (
                DmKeysSubject::ApproveCopy {
                    copy: id(B),
                    copy_public_sha256: dm_copy_public_sha256(&[0x33; 32]),
                    poster: id(C),
                },
                4,
                "d6a8f63e8922d8c7a3612897a670a6c4bfda473063d30ab21f4f8960fbc80c71",
            ),
            (
                DmKeysSubject::Reset {
                    key: id(B),
                    public_sha256,
                    retired: id(C),
                },
                5,
                "eb0da10c94976b0d8fcd2f29ffdf14581911325121f7ec88675255330687cf2f",
            ),
            (
                DmKeysSubject::AcceptCopy(id(B)),
                6,
                "9a95b6d748ae33224f8406d78b5bdc881e4ed762601ea65a166301a41560bd08",
            ),
            (
                DmKeysSubject::ReplaceWrap {
                    copy: id(B),
                    key: id(C),
                    wrap_sha256: wrap_digest,
                },
                7,
                "aa94c816f4edb04f2b419004235d0551cb8c1cac2c0b66967443c7083955bc57",
            ),
            (
                DmKeysSubject::AcceptReplace {
                    copy: id(B),
                    key: id(C),
                    wrap_sha256: wrap_digest,
                },
                8,
                "548d850983b1abd8576e31e68597e5a3a0c5b769bc76e4ac5eec946c1fe77bb5",
            ),
            (
                DmKeysSubject::AutoRotate {
                    key: id(B),
                    public_sha256,
                    retired: id(C),
                },
                9,
                "8a89fff41dcf7bdc4bed0df39774ef83a2bb5a5b26b7ce907b1562ce86cf5174",
            ),
            (
                DmKeysSubject::DisableReplace {
                    copy: id(B),
                    key: id(C),
                    public_sha256,
                    retired: id(A),
                    recipients_sha256,
                },
                10,
                "cc3453af4b07b2133e8d1702964ce0db9ffc2a5d96aabb58b40d0707953c5e88",
            ),
            (
                DmKeysSubject::ReplaceUnlinked {
                    key: id(B),
                    public_sha256,
                    retired: id(C),
                    recipients_sha256,
                },
                11,
                "0af5660a2d034daeb57d5e6ffe84fc5f2a8441ffe92130c699236740142be567",
            ),
        ];
        assert_eq!(
            hex::encode(dm_copy_public_sha256(&[0x33; 32])),
            "deb0e38ced1e41de6f92e70e80c418d2d356afaaa99e26f5939dbc7d3ef4772a"
        );
        let purposes: Vec<DmKeysPurpose> =
            cases.iter().map(|(s, _, _)| s.purpose()).collect();
        assert_eq!(purposes, DmKeysPurpose::ALL);
        for (subject, tag, want) in cases {
            let approval = Approval::DmKeys { operator, subject };
            let bytes = approval.canonical_bytes();
            assert_eq!(bytes.len(), subject.purpose().canonical_len());
            assert_eq!(bytes[0], 0x14);
            assert_eq!(&bytes[1..17], &uuid_bytes(operator));
            assert_eq!(bytes[17], tag);
            assert_eq!(&bytes[18..34], &uuid_bytes(id::<OperatorDmKeyId>(B)));
            match subject {
                DmKeysSubject::Create { .. } | DmKeysSubject::Rotate { .. } => {
                    assert_eq!(&bytes[34..], &public_sha256)
                }
                DmKeysSubject::ApproveCopy { .. } => {
                    assert_eq!(bytes.len(), 82);
                    assert_eq!(
                        &bytes[34..66],
                        &dm_copy_public_sha256(&[0x33; 32])
                    );
                    assert_eq!(&bytes[66..], &uuid_bytes(id::<AgentId>(C)));
                }
                DmKeysSubject::Reset { .. }
                | DmKeysSubject::AutoRotate { .. } => {
                    assert_eq!(bytes.len(), 82);
                    assert_eq!(&bytes[34..66], &public_sha256);
                    assert_eq!(
                        &bytes[66..],
                        &uuid_bytes(id::<OperatorDmKeyId>(C))
                    );
                }
                DmKeysSubject::ReplaceWrap { .. }
                | DmKeysSubject::AcceptReplace { .. } => {
                    assert_eq!(
                        &bytes[34..50],
                        &uuid_bytes(id::<OperatorDmKeyId>(C))
                    );
                    assert_eq!(&bytes[50..], &wrap_digest);
                }
                DmKeysSubject::ReplaceUnlinked { .. } => {
                    assert_eq!(bytes.len(), 114);
                    assert_eq!(&bytes[34..66], &public_sha256);
                    assert_eq!(
                        &bytes[66..82],
                        &uuid_bytes(id::<OperatorDmKeyId>(C))
                    );
                    assert_eq!(&bytes[82..], &recipients_sha256);
                }
                DmKeysSubject::DisableReplace { .. } => {
                    assert_eq!(bytes.len(), 130);
                    assert_eq!(
                        &bytes[34..50],
                        &uuid_bytes(id::<OperatorDmKeyId>(C))
                    );
                    assert_eq!(&bytes[50..82], &public_sha256);
                    assert_eq!(
                        &bytes[82..98],
                        &uuid_bytes(id::<OperatorDmKeyId>(A))
                    );
                    assert_eq!(&bytes[98..], &recipients_sha256);
                }
                _ => assert_eq!(bytes.len(), 34),
            }
            let mut preimage = CONTEXT.to_vec();
            preimage.extend(NONCE);
            preimage.extend(bytes);
            assert_eq!(hex::encode(sha256(&preimage)), want, "{subject:?}");
        }
        // Another key under the same id is another challenge
        let other = Approval::DmKeys {
            operator,
            subject: DmKeysSubject::Create {
                key: id(B),
                public_sha256: dm_key_public_sha256(&[0x11; 32], &[0x23; 32]),
            },
        };
        let first = Approval::DmKeys {
            operator,
            subject: cases[0].0,
        };
        assert_ne!(other.challenge(&NONCE), first.challenge(&NONCE));
        // The purpose names on the wire
        let names: Vec<String> = DmKeysPurpose::ALL
            .iter()
            .map(|p| {
                serde_json::to_value(p)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            names,
            [
                "create",
                "add_copy",
                "rotate",
                "remove_copy",
                "approve_copy",
                "reset",
                "accept_copy",
                "replace_wrap",
                "accept_replace",
                "auto_rotate",
                "disable_replace",
                "replace_unlinked"
            ]
        );
        // A reset of another generation is another challenge
        let other_retired = Approval::DmKeys {
            operator,
            subject: DmKeysSubject::Reset {
                key: id(B),
                public_sha256,
                retired: id(A),
            },
        };
        let reset = Approval::DmKeys {
            operator,
            subject: cases[5].0,
        };
        assert_ne!(other_retired.challenge(&NONCE), reset.challenge(&NONCE));
    }

    /// 0x15's bytes: the operator id and the window id the start drew,
    /// pinned (Python `hashlib`)
    #[test]
    fn open_window_bytes() {
        let operator: OperatorId = id(A);
        let window: OperatorCheckWindowId = id(B);
        let approval = Approval::OpenWindow { operator, window };
        let bytes = approval.canonical_bytes();
        assert_eq!(bytes[0], 0x15);
        assert_eq!(&bytes[1..17], &uuid_bytes(operator));
        assert_eq!(&bytes[17..], &uuid_bytes(window));
        let mut preimage = CONTEXT.to_vec();
        preimage.extend(NONCE);
        preimage.extend(bytes);
        assert_eq!(
            hex::encode(sha256(&preimage)),
            "6a924fcc4deef0ccac1bac0ee1ee65a860ff91b6979df54efbe829febc7edbea"
        );
        // Another window is another challenge
        let other = Approval::OpenWindow {
            operator,
            window: OperatorCheckWindowId::new(),
        };
        assert_ne!(approval.challenge(&NONCE), other.challenge(&NONCE));
    }

    /// 0x17's bytes: the two ids, then the two commitments, read back to
    /// the same struct. The commitments and the challenge are pinned by an
    /// independent computation (Python `hashlib`, from the formula in
    /// `BoundPortalMessage`'s docs)
    #[test]
    fn portal_message_bound_bytes_round_trip() {
        let m = bound();
        assert_eq!(hex::encode(m.recipient.as_bytes()), RECIPIENT_COMMIT);
        assert_eq!(hex::encode(m.body.as_bytes()), BODY_COMMIT);
        let bytes = Approval::PortalMessageBound(m).canonical_bytes();
        assert_eq!(bytes.len(), BoundPortalMessage::LEN);
        assert_eq!(bytes.len(), 97);
        assert_eq!(bytes[0], 0x17);
        assert_eq!(&bytes[1..17], &uuid_bytes(id::<OperatorActionId>(A)));
        assert_eq!(&bytes[17..33], &uuid_bytes(id::<MessageId>(B)));
        assert_eq!(&bytes[33..65], m.recipient.as_bytes());
        assert_eq!(&bytes[65..], m.body.as_bytes());
        // No raw recipient id and no plain body hash in the signed bytes
        assert!(!bytes.windows(16).any(|w| w == uuid_bytes(id::<AgentId>(C))));
        assert!(!bytes.windows(32).any(|w| w == sha256(BODY)));
        assert_eq!(BoundPortalMessage::parse(&bytes), Ok(m));
        // Another body, recipient, salt or message is another challenge
        let other_salt = BoundSalts {
            body: BindingSalt::from([9; 32]),
            ..salts()
        };
        for other in [
            BoundPortalMessage::commit(
                id(A),
                id(B),
                id(C),
                b"I, the Steward, testify!",
                &salts(),
            ),
            BoundPortalMessage::commit(id(A), id(B), id(A), BODY, &salts()),
            BoundPortalMessage::commit(id(A), id(B), id(C), BODY, &other_salt),
            BoundPortalMessage {
                message: id(A),
                ..m
            },
        ] {
            assert_ne!(
                Approval::PortalMessageBound(other).challenge(&NONCE),
                Approval::PortalMessageBound(m).challenge(&NONCE)
            );
        }
        // The domains keep the two commitments apart
        assert_ne!(
            Commitment::recipient(&salts().body, id(C)),
            Commitment::body(&salts().body, &uuid_bytes(id::<AgentId>(C)))
        );
    }

    /// `SHA-256("agora/bound/recipient/v1\n" ‖ 00..1f ‖ C)` and
    /// `SHA-256("agora/bound/body/v1\n" ‖ 20..3f ‖ BODY)`, by Python
    /// `hashlib`
    const RECIPIENT_COMMIT: &str =
        "827a07162f83df54d42bd6f71674877c3801c5fa1c71e82461e7a6d2a53d8270";
    const BODY_COMMIT: &str =
        "e8097396e9d3eac57764f5952122579227e3d1d703bed026d0bfb1b3dcb41869";

    /// Wrong lengths and tags are refused, each by name; 0x13 is not 0x17
    #[test]
    fn portal_message_bound_refuses_other_bytes() {
        let bytes = Approval::PortalMessageBound(bound()).canonical_bytes();
        assert_eq!(
            BoundPortalMessage::parse(&[]),
            Err(CanonicalBytesError::Empty)
        );
        for len in [1, 33, 81, 96] {
            assert_eq!(
                BoundPortalMessage::parse(&bytes[..len]),
                Err(CanonicalBytesError::Length {
                    kind: TapKind::PortalMessageBound,
                    expected: 97,
                    got: len,
                })
            );
        }
        let mut long = bytes.clone();
        long.push(0);
        assert!(matches!(
            BoundPortalMessage::parse(&long),
            Err(CanonicalBytesError::Length { got: 98, .. })
        ));
        let unbound = Approval::PortalMessage {
            action: id(A),
            message: id(B),
        }
        .canonical_bytes();
        assert_eq!(
            BoundPortalMessage::parse(&unbound),
            Err(CanonicalBytesError::OtherKind {
                expected: TapKind::PortalMessageBound,
                got: 0x13,
            })
        );
        // Even 0x13's tag on 0x17's length
        let mut relabelled = bytes.clone();
        relabelled[0] = 0x13;
        assert!(BoundPortalMessage::parse(&relabelled).is_err());
    }

    /// A stored 0x13 assertion's bytes and challenge are unchanged, and it
    /// is never read as bound
    #[test]
    fn a_stored_0x13_is_unchanged() {
        let unbound = Approval::PortalMessage {
            action: id(A),
            message: id(B),
        };
        let bytes = unbound.canonical_bytes();
        assert_eq!(bytes[0], 0x13);
        assert_eq!(&bytes[1..17], &uuid_bytes(id::<OperatorActionId>(A)));
        assert_eq!(&bytes[17..], &uuid_bytes(id::<MessageId>(B)));
        assert_eq!(hex::encode(unbound.challenge(&NONCE)), VECTORS[16][..32]);
        assert_eq!(
            BoundPortalMessage::parse(&bytes),
            Err(CanonicalBytesError::OtherKind {
                expected: TapKind::PortalMessageBound,
                got: 0x13,
            })
        );
    }

    /// A salt is hex on the wire, exactly 32 bytes, and never printed; a
    /// body digest (the ceremony's) is never printed either
    #[test]
    fn salts_are_hex_and_never_printed() {
        let salt = salts().recipient;
        let json = serde_json::to_value(salt).unwrap();
        assert_eq!(json, hex::encode(salt.as_bytes()));
        assert_eq!(serde_json::from_value::<BindingSalt>(json).unwrap(), salt);
        for bad in ["00", &"00".repeat(33), "zz"] {
            assert!(
                serde_json::from_value::<BindingSalt>(serde_json::json!(bad))
                    .is_err(),
                "{bad}"
            );
        }
        assert_eq!(format!("{salt:?}"), "BindingSalt([REDACTED])");
        let printed = format!("{:?}", salts());
        assert!(
            !printed.contains(&hex::encode(salt.as_bytes())),
            "{printed}"
        );
        assert_eq!(
            format!("{:?}", BodyDigest::of(BODY)),
            "BodyDigest([REDACTED])"
        );
        assert_ne!(BoundSalts::random(), BoundSalts::random());
    }
}
