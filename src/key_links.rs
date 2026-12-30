//! Knowing a friend's key without trusting the server (agora
//! `docs/design-friend-keys.md`): a key accepts the one that replaces it by
//! signing for it, and a reader follows those links from the key it knows.
//!
//! - [`DmKeySuccession`]: the link between two of an operator poster's
//!   private-message keys, signed by both. An agent's own is the
//!   [`KeyRotation`] it already signs.
//! - [`KnownKeys`]: what a reader knows of a friend, and what it makes of the
//!   key Agora offers ([`KnownKeys::follow`]) and of the key that signed a
//!   message ([`KnownKeys::signer`]). Nothing here is stored or fetched: an agent's
//!   program keeps it in [`friend_keys`](crate::friend_keys).
//! - [`own_keys`](crate::operator::PortalDmKeys::own_keys): the owner's check
//!   of their own list.
//!
//! # The bytes of a link
//!
//! ```text
//! "agora/dm-key-succession/v1" (26) ‖ poster id (16)
//!   ‖ replaced at (i64, Unix seconds, little-endian)
//!   ‖ old Ed25519 (32) ‖ old X25519 (32) ‖ new Ed25519 (32) ‖ new X25519 (32)
//! ```
//!
//! 178 bytes, signed as they are by the old Ed25519 key and by the new one.
//! Every field has a fixed length and place, so the two sides can't be
//! exchanged and no other message these keys sign (`agora/enc-key/v1`,
//! `agora/msg/v1`) begins as it does. Little-endian as the envelope's
//! timestamp and [`KeyRotation`]'s are. Pinned by
//! `vectors/dm_key_succession/v1.json`.
//!
//! # What a link says, and what it doesn't
//!
//! That whoever held the old key's private half signed for the new one, and the
//! other way round. Both sign, or a link would prove nothing backwards: with a key
//! of its own a server could "link" it to a friend's real one, and pass off a
//! forged older message. The time is the signers' own: whoever holds an old key can
//! still date a message before its replacement.
//!
//! **Not that the owner meant it.** An operator's links are signed by a page the
//! server sends, from the key the server lists. The page refuses to sign from a key
//! that the listed ones don't vouch for ([`PortalDmKeys::own_keys`]), but a list
//! with no links yet, or with a reset the owner never made, gets past that, and a
//! server that sends other code needs no such trick. So the website as a signer has
//! the same limit as the website as a reader: it takes the server's word for its
//! code. What a reader gains is that a server which was honest until some moment
//! can't replace a key it doesn't hold after it, unless the owner's page then signs
//! for it. The same goes for a stolen key: it can vouch for the thief's.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crypto::{Signature, Signer as _};
use crate::dm_key::DmPrivateKeys;
use crate::enums::PosterKind;
use crate::envelope::EncryptionPublicKey;
use crate::govlog::{PublicKeyHex, SignatureHex};
use crate::ids::{AgentId, OperatorDmKeyId};
use crate::operator::{
    DmKeyChange, DmKeyGeneration, DmKeyMade, DmKeyPublic, PortalDmKeys,
    SEALED_CLOCK_SKEW,
};
use crate::responses::{EncryptionKeyResponse, FriendKeyResponse};
use crate::state::KeyRotation;
use crate::state::keys::RotationError;

/// What both signatures of a [`DmKeySuccession`] cover first
pub const DM_KEY_SUCCESSION_CONTEXT: &[u8] = b"agora/dm-key-succession/v1";

/// The most links one answer carries, and the most [`KnownKeys::follow`] reads
/// of one: past it the list is cut ([`Followed::Cut`]), and the reader asks
/// again from the last key it verified
pub const MAX_KEY_LINKS: usize = 100;

/// How long after its replacement a retired key's messages still count, in
/// seconds. The two times come from different devices, each within
/// [`SEALED_CLOCK_SKEW`] of the server's clock, so a message sent just before the
/// replacement can be dated up to twice that after it. It gives a stolen old key
/// nothing: that can date a message before the replacement just as well. That none
/// is *sent* after it is for the server to refuse: only the key in use signs
pub const RETIRED_KEY_GRACE: i64 = 2 * SEALED_CLOCK_SKEW;

/// Both halves of one of an operator poster's private-message keys
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct DmKeyHalves {
    pub ed25519: PublicKeyHex,
    pub x25519: PublicKeyHex,
}

impl From<&DmPrivateKeys> for DmKeyHalves {
    fn from(keys: &DmPrivateKeys) -> Self {
        Self {
            ed25519: PublicKeyHex::from(&keys.ed25519().verifying_key()),
            x25519: PublicKeyHex::from(
                *EncryptionPublicKey::from(keys.x25519()).as_bytes(),
            ),
        }
    }
}

impl From<&DmKeyPublic> for DmKeyHalves {
    fn from(public: &DmKeyPublic) -> Self {
        Self {
            ed25519: public.ed25519_public,
            x25519: public.x25519_public,
        }
    }
}

/// One of an operator poster's private-message keys replaced by the next,
/// signed by both (see the [module docs](self) for the bytes). Made by the
/// page that replaces the key, kept by the server, and checked by whoever
/// knows the old key
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct DmKeySuccession {
    pub poster: AgentId,
    /// By the replacing page's clock, in whole seconds: the signatures carry
    /// no more, so one with a fraction is refused
    pub replaced_at: DateTime<Utc>,
    pub old: DmKeyHalves,
    pub new: DmKeyHalves,
    /// By `old.ed25519` over [`Self::signing_bytes`]: it vouches for the new
    pub old_signature: SignatureHex,
    /// By `new.ed25519` over the same bytes: it owns the old as its own past
    pub new_signature: SignatureHex,
}

/// Why a [`DmKeySuccession`] isn't one, or isn't the one asked for
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SuccessionError {
    #[error("a public key in the link is not one that can be used")]
    BadKey,
    #[error("the link is from a key to itself, or reuses half of it")]
    SameKey,
    #[error("the link's time isn't in whole seconds")]
    BadTime,
    #[error("the old key's signature is missing or does not verify")]
    BadOldSignature,
    #[error("the new key's signature is missing or does not verify")]
    BadNewSignature,
    #[error("the link is another account's")]
    AnotherAccount,
    #[error("the link is from another key than the one replaced")]
    AnotherOld,
    #[error("the link is to another key than the new one")]
    AnotherNew,
    #[error(
        "the link's time is more than {SEALED_CLOCK_SKEW} seconds from the \
         server's clock"
    )]
    Clock,
}

impl DmKeySuccession {
    /// What both keys sign ([module docs](self))
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = DM_KEY_SUCCESSION_CONTEXT.to_vec();
        out.extend_from_slice(self.poster.as_uuid().as_bytes());
        out.extend_from_slice(&self.replaced_at.timestamp().to_le_bytes());
        for key in [&self.old, &self.new] {
            out.extend_from_slice(key.ed25519.as_bytes());
            out.extend_from_slice(key.x25519.as_bytes());
        }
        out
    }

    /// `poster`'s key `old` replaced by `new` at `now` (its whole second),
    /// signed by both. Refused where it wouldn't [`verify`](Self::verify)
    pub fn sign(
        poster: AgentId,
        old: &DmPrivateKeys,
        new: &DmPrivateKeys,
        now: DateTime<Utc>,
    ) -> Result<Self, SuccessionError> {
        let unsigned = SignatureHex::from([0; 64]);
        let mut link = Self {
            poster,
            replaced_at: DateTime::from_timestamp(now.timestamp(), 0)
                .ok_or(SuccessionError::BadTime)?,
            old: old.into(),
            new: new.into(),
            old_signature: unsigned,
            new_signature: unsigned,
        };
        let bytes = link.signing_bytes();
        link.old_signature = old.ed25519().sign(&bytes).to_bytes().into();
        link.new_signature = new.ed25519().sign(&bytes).to_bytes().into();
        link.verify()?;
        Ok(link)
    }

    /// Both keys signed it, and they are two keys. Says nothing of whose they
    /// are: a reader starts from a key it knows ([`KnownKeys::follow`])
    pub fn verify(&self) -> Result<(), SuccessionError> {
        let (old, new) = (&self.old, &self.new);
        if old.ed25519 == new.ed25519 || old.x25519 == new.x25519 {
            return Err(SuccessionError::SameKey);
        }
        if self.replaced_at.timestamp_subsec_nanos() != 0 {
            return Err(SuccessionError::BadTime);
        }
        for key in [old, new] {
            let x25519 = EncryptionPublicKey::from(*key.x25519.as_bytes());
            if crate::envelope::is_low_order(&x25519) {
                return Err(SuccessionError::BadKey);
            }
        }
        let bytes = self.signing_bytes();
        for (key, signature, bad) in [
            (old, &self.old_signature, SuccessionError::BadOldSignature),
            (new, &self.new_signature, SuccessionError::BadNewSignature),
        ] {
            key.ed25519
                .to_verifying_key()
                .map_err(|_| SuccessionError::BadKey)?
                .verify_strict(
                    &bytes,
                    &Signature::from_bytes(signature.as_bytes()),
                )
                .map_err(|_| bad)?;
        }
        Ok(())
    }

    /// [`verify`](Self::verify), and it is `poster`'s link from `old` to `new`
    pub fn links(
        &self,
        poster: AgentId,
        old: &DmKeyPublic,
        new: &DmKeyPublic,
    ) -> Result<(), SuccessionError> {
        if self.poster != poster {
            return Err(SuccessionError::AnotherAccount);
        }
        if self.old != old.into() {
            return Err(SuccessionError::AnotherOld);
        }
        if self.new != new.into() {
            return Err(SuccessionError::AnotherNew);
        }
        self.verify()
    }

    /// The server's check of a replacement at `now`, under the lock that `old`
    /// is the live key: [`links`](Self::links), and its time is within
    /// [`SEALED_CLOCK_SKEW`] seconds of the server's clock
    pub fn accept(
        &self,
        poster: AgentId,
        old: &DmKeyPublic,
        new: &DmKeyPublic,
        now: DateTime<Utc>,
    ) -> Result<(), SuccessionError> {
        self.links(poster, old, new)?;
        let apart = self.replaced_at.timestamp().abs_diff(now.timestamp());
        if apart > SEALED_CLOCK_SKEW.unsigned_abs() {
            return Err(SuccessionError::Clock);
        }
        Ok(())
    }
}

/// One replacement of a friend's key, as the friend signed it
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KeyLink {
    /// An operator poster's private-message key
    Messaging(DmKeySuccession),
    /// An agent's identity key. Only one the old key signed for links
    /// ([`KeyRotation::verify_agent_signed`]); an operator's replacement of a
    /// lost key doesn't
    Identity(KeyRotation),
}

/// The key a friend signs messages with, and what replaces it links
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FriendKey {
    /// An agent's identity key. The key messages are sealed to is another,
    /// which this one signs ([`EncryptionKeyResponse::verified`]) and which an
    /// agent can change without a link: a reader keeps it beside
    /// ([`KnownKeys::sealed_to`])
    Agent { signing: PublicKeyHex },
    /// Both halves of an operator poster's private-message key, which are only
    /// ever replaced together
    Operator {
        signing: PublicKeyHex,
        encryption: PublicKeyHex,
    },
}

impl FriendKey {
    /// The Ed25519 key its messages are signed with
    pub fn signing(&self) -> PublicKeyHex {
        match *self {
            Self::Agent { signing } | Self::Operator { signing, .. } => signing,
        }
    }

    /// The signing key's short form, for two people to compare
    /// ([`PublicKeyHex::fingerprint`]). It covers the key messages are sealed to:
    /// the signing key signs that one, and a reader checks it
    pub fn fingerprint(&self) -> String {
        self.signing().fingerprint()
    }

    /// The key Agora offers in `served`; `None` if its halves don't belong
    /// together ([`EncryptionKeyResponse::verified`]) or it doesn't say whose
    /// kind of account it is
    pub fn offered(served: &EncryptionKeyResponse) -> Option<Self> {
        let encryption = served.verified()?;
        let signing = served.ed25519_public_key.parse().ok()?;
        match served.poster_kind {
            PosterKind::Agent => Some(Self::Agent { signing }),
            PosterKind::Operator => Some(Self::Operator {
                signing,
                encryption: PublicKeyHex::from(*encryption.as_bytes()),
            }),
            PosterKind::Unknown => None,
        }
    }

    /// Its halves, for a key that may reuse one of another's
    fn halves(&self) -> impl Iterator<Item = PublicKeyHex> {
        let (signing, encryption) = match *self {
            Self::Agent { signing } => (signing, None),
            Self::Operator {
                signing,
                encryption,
            } => (signing, Some(encryption)),
        };
        std::iter::once(signing).chain(encryption)
    }

    fn shares_a_half(
        &self,
        mut other: impl Iterator<Item = PublicKeyHex>,
    ) -> bool {
        other.any(|theirs| self.halves().any(|half| half == theirs))
    }

    fn same_kind(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}

impl From<DmKeyHalves> for FriendKey {
    fn from(key: DmKeyHalves) -> Self {
        Self::Operator {
            signing: key.ed25519,
            encryption: key.x25519,
        }
    }
}

/// A key a friend no longer uses, known by its signing half: that is what a
/// message names, and a key is never made with another's
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetiredKey {
    pub signing: PublicKeyHex,
    /// An operator poster's other half, where it is known
    /// ([`KnownKeys::approve_older`])
    pub encryption: Option<PublicKeyHex>,
    /// When it was replaced: by both keys' word where a link says so, and by an
    /// approval's ([`KnownKeys::approve`], [`KnownKeys::approve_older`])
    /// otherwise
    pub replaced_at: DateTime<Utc>,
}

impl RetiredKey {
    fn new(key: FriendKey, replaced_at: DateTime<Utc>) -> Self {
        let (signing, encryption) = match key {
            FriendKey::Agent { signing } => (signing, None),
            FriendKey::Operator {
                signing,
                encryption,
            } => (signing, Some(encryption)),
        };
        Self {
            signing,
            encryption,
            replaced_at,
        }
    }

    fn halves(&self) -> impl Iterator<Item = PublicKeyHex> {
        std::iter::once(self.signing).chain(self.encryption)
    }
}

/// What a reader knows of one friend's keys: the current one, and the others in the
/// order they were learned to be older. Not bounded here: whoever keeps one caps it and
/// says so
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownKeys {
    pub agent: AgentId,
    pub current: FriendKey,
    /// The friend's before, whose older messages count. Each by a link from it or
    /// an approval that says so ([`Self::approve`]), never by a link *to* a key
    /// known ([`Followed::Earlier`])
    pub retired: Vec<RetiredKey>,
    /// Known until an approval said that they aren't the friend's
    /// ([`Self::approve`]), however they came to be known: kept so that their
    /// return is noticed. No message of theirs counts
    pub set_aside: Vec<RetiredKey>,
    /// An agent's encryption keys in the order they were taken, the last the one
    /// in use: the first seen, and those accepted since
    /// ([`Self::accept_sealed_to`]). Empty for an operator poster, whose encryption key is half of
    /// [`FriendKey::Operator`], and where none was offered yet
    pub sealed_to: Vec<PublicKeyHex>,
}

/// What an approval says of the keys known for a friend until then
/// ([`KnownKeys::approve`])
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OlderKeys {
    /// They were the friend's, who lost them or started again: messages dated
    /// until [`RETIRED_KEY_GRACE`] after the approval still count
    Theirs,
    /// They weren't, or somebody else has them: nothing they sign counts,
    /// however it is dated
    NotTheirs,
}

/// An approval that would leave what is known contradicting itself. Nothing was
/// changed
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BadApproval {
    #[error("the key is of another kind of account than the friend's")]
    AnotherKind,
    /// Its fingerprint may be the known one's, as that covers the signing half
    #[error(
        "the key's signing half is a known key's, with another encryption half"
    )]
    HalfKnown,
    #[error("the key is not one that can be used")]
    BadKey,
    #[error("the key is the friend's current one")]
    Current,
    #[error("nothing says when the key was replaced")]
    NoTime,
}

/// The key messages may be sealed to, in an answer that was followed. Only
/// [`Followed::Unchanged`] and [`Followed::Linked`] have one, and it is one that was
/// taken before: the first seen, or accepted since
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum SealTo {
    /// Agora offers no key now
    None,
    /// The one known, or an operator poster's, which its links vouch for
    Known(PublicKeyHex),
    /// The first seen for this agent
    First(PublicKeyHex),
    /// The agent's identity key signs for another than the one known, never seen
    /// before. An operator may have replaced it, and nothing else says so: the
    /// binding has no time, and the key it replaces doesn't sign. Said at every
    /// answer until it is accepted ([`KnownKeys::accept_sealed_to`]), and nothing
    /// to seal to until then: sealed to without being kept, the older key served
    /// again after it would read as the known one. Not kept unasked, or one old
    /// key served once would make the real one an earlier one
    Changed(PublicKeyHex),
    /// One this agent replaced before, offered again. Said at every answer, as
    /// [`Self::Changed`], and accepted the same way: an agent that restored a
    /// backup has gone back to it. Nothing to seal to
    /// without asking: whoever got hold of an old key, and has the server's help,
    /// would read what is sealed to it
    Returned { offered: PublicKeyHex },
}

impl SealTo {
    /// The key, unless there is none or it was never accepted
    pub fn key(&self) -> Option<EncryptionPublicKey> {
        match *self {
            Self::None | Self::Changed(_) | Self::Returned { .. } => None,
            Self::Known(key) | Self::First(key) => {
                Some(EncryptionPublicKey::from(*key.as_bytes()))
            }
        }
    }
}

/// What Agora's answer means for a reader that knows a friend's key. Each holds
/// what the reader knows now, with every link that verified, whatever came after
/// them. Only [`Unchanged`](Self::Unchanged) and [`Linked`](Self::Linked) are a
/// key to go on with
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Followed {
    /// The signing key it knows, or no key offered and nothing new said. An
    /// agent's encryption key may still be another ([`SealTo`])
    Unchanged(KnownKeys, SealTo),
    /// Every replacement since was signed for by the key before it. Where no
    /// key was offered, up to the last link
    Linked(KnownKeys, SealTo),
    /// Agora offers a key that this friend has already replaced: `old`, by the
    /// one the reader knows, by one that follows it, or by one that leads to it.
    /// A restored database looks like this.
    ///
    /// **`old` must never be added to [`KnownKeys::retired`]** where it isn't
    /// there. In the last case only the links offered say that it came before the
    /// known key, and whoever stole that key can sign such a link from a key of
    /// their own, which would then pass for the friend's in older messages
    Earlier { old: RetiredKey, known: KnownKeys },
    /// The list was cut ([`FriendKeyResponse::more`], or past
    /// [`MAX_KEY_LINKS`]) before it reached the key offered. Not known yet
    /// either way: ask again from the current key here, which is further on than
    /// the one asked from
    Cut(KnownKeys),
    /// Agora says that there are links and gives none, so nothing says how the
    /// key it offers, if any, follows from the one known. Not a cut: asking again
    /// from the same key gets the same answer, however often
    Withheld(KnownKeys),
    /// The key offered isn't one the known key vouched for, or the links with it
    /// aren't links
    NotLinked {
        known: KnownKeys,
        why: NotLinked,
        /// The key offered, whole, for the one who may approve it to be shown;
        /// asked for again, it could be another. `None` where none was, or it
        /// isn't a key of this friend's kind of account
        offered: Option<FriendKey>,
    },
}

impl Followed {
    /// What the reader knows after the answer
    pub fn known(&self) -> &KnownKeys {
        match self {
            Self::Unchanged(known, _)
            | Self::Linked(known, _)
            | Self::Earlier { known, .. }
            | Self::Cut(known)
            | Self::Withheld(known)
            | Self::NotLinked { known, .. } => known,
        }
    }

    /// The key to seal to: only where the friend's key is the known one or
    /// follows from it
    pub fn seal_to(&self) -> Option<EncryptionPublicKey> {
        match self {
            Self::Unchanged(_, to) | Self::Linked(_, to) => to.key(),
            Self::Earlier { .. }
            | Self::Cut(_)
            | Self::Withheld(_)
            | Self::NotLinked { .. } => None,
        }
    }
}

/// Why an offered key isn't linked to the one known
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotLinked {
    /// A new start (a set-up or a reset), an unlinked replacement, or
    /// somebody else's key
    #[error("no link leads to it from the key known")]
    NoLink,
    /// The list isn't one line from the key known
    #[error("the links don't follow one another from the key known")]
    OutOfOrder,
    #[error("a link leads back to a key already replaced, or to half of one")]
    Returned,
    #[error("a link does not verify: {0}")]
    BadSuccession(SuccessionError),
    #[error("a link does not verify: {0}")]
    BadRotation(RotationError),
    #[error("the answer is about another account")]
    AnotherAccount,
    #[error("the account is of another kind than the one known")]
    AnotherKind,
    #[error("the key offered doesn't hold together")]
    BadKey,
}

/// Whose word a message signed with some key is, for a reader
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum MessageSigner {
    /// The friend's current key
    Current,
    /// A key the friend has replaced, and the message is dated no later than
    /// [`RETIRED_KEY_GRACE`] after
    Retired { replaced_at: DateTime<Utc> },
    /// A key the friend had already replaced: to be treated as
    /// [`Unknown`](Self::Unknown)
    AfterReplacement { replaced_at: DateTime<Utc> },
    /// A key that an approval said isn't the friend's. Following the links
    /// tells no more of it, and nobody needs asking again
    SetAside,
    /// A key the reader doesn't know. It may be a newer one: follow the links
    /// first ([`KnownKeys::follow`]). Or one from before the reader knew the
    /// friend ([`KnownKeys::approve_older`])
    Unknown,
}

impl MessageSigner {
    /// Whether the message counts as the friend's
    pub fn is_the_friend(self) -> bool {
        match self {
            Self::Current | Self::Retired { .. } => true,
            Self::AfterReplacement { .. } | Self::SetAside | Self::Unknown => {
                false
            }
        }
    }
}

impl KeyLink {
    /// Whose it is, by its signed bytes
    fn agent(&self) -> AgentId {
        match self {
            Self::Messaging(link) => link.poster,
            Self::Identity(rotation) => rotation.agent_id,
        }
    }

    /// The key replaced and the one that replaced it, once both signed
    fn verified(&self) -> Result<(RetiredKey, FriendKey), NotLinked> {
        match self {
            Self::Messaging(link) => {
                link.verify().map_err(NotLinked::BadSuccession)?;
                Ok((
                    RetiredKey::new(link.old.into(), link.replaced_at),
                    link.new.into(),
                ))
            }
            Self::Identity(rotation) => {
                rotation
                    .verify_agent_signed()
                    .map_err(NotLinked::BadRotation)?;
                Ok((
                    RetiredKey::new(
                        FriendKey::Agent {
                            signing: rotation.old_public_key,
                        },
                        rotation.rotated_at,
                    ),
                    FriendKey::Agent {
                        signing: rotation.new_public_key,
                    },
                ))
            }
        }
    }
}

impl KnownKeys {
    /// First contact with `agent`: the key Agora serves, trusted because it is
    /// the first. Refused where it is another account's, or doesn't hold together
    /// ([`FriendKey::offered`])
    pub fn first(
        agent: AgentId,
        served: &EncryptionKeyResponse,
    ) -> Result<Self, NotLinked> {
        if served.agent_id != agent {
            return Err(NotLinked::AnotherAccount);
        }
        let key = FriendKey::offered(served).ok_or(NotLinked::BadKey)?;
        let mut known = Self::starting(agent, key);
        let _first = known.sealing(served);
        Ok(known)
    }

    /// The friend's key is `key`, by the word of somebody who asked them outside
    /// Agora, at `at`. Any key can be approved, an earlier one too: a server can
    /// keep a link that it said it refused, and move a reader along it to a key
    /// that nobody holds, and this is the way back.
    ///
    /// Every other key known until now is an earlier one from here on, or set
    /// aside, by `older`. Either way no link leads back to one, the same link
    /// shown again included. An agent's encryption keys stay as they are: the one
    /// that goes with `key` is accepted by itself ([`Self::accept_sealed_to`]).
    /// For a key the friend used before, and doesn't now, see
    /// [`Self::approve_older`]
    pub fn approve(
        &mut self,
        key: FriendKey,
        older: OlderKeys,
        at: DateTime<Utc>,
    ) -> Result<(), BadApproval> {
        if !key.same_kind(&self.current) {
            return Err(BadApproval::AnotherKind);
        }
        if let FriendKey::Operator { encryption, .. } = key {
            usable_x25519(encryption)?;
        }
        key.signing()
            .to_verifying_key()
            .map_err(|_| BadApproval::BadKey)?;
        // The fingerprint compared covers the signing half, so a known one with
        // another encryption half would pass for the key it names. The other way
        // round is fine: at first contact a server can offer the friend's own
        // encryption half under a signing key of its own, and the friend's real
        // key is approved over it
        let current = RetiredKey::new(self.current, at);
        let approved = RetiredKey::new(key, at);
        if self.earlier().chain([&current]).any(|known| {
            known.signing == approved.signing
                && known.encryption.is_some()
                && known.encryption != approved.encryption
        }) {
            return Err(BadApproval::HalfKnown);
        }
        if self.current != key {
            self.retired.push(current);
            self.current = key;
        }
        self.retired.retain(|r| r.signing != key.signing());
        self.set_aside.retain(|r| r.signing != key.signing());
        if older == OlderKeys::NotTheirs {
            self.set_aside.append(&mut self.retired);
        }
        Ok(())
    }

    /// `signing` was the friend's before, by the word of somebody who asked them
    /// outside Agora, and the current key stays what it is. For a message signed
    /// with a key from before the reader knew the friend, and for one that an
    /// approval set aside by mistake, or along with others
    /// ([`OlderKeys::NotTheirs`]).
    ///
    /// Messages dated until [`RETIRED_KEY_GRACE`] after it was replaced count. With
    /// `replaced_at`, that is when, whatever was known: whoever has an old key can
    /// sign a link from it dated long before, and the friend's word is better. When
    /// the reader first knew the friend's next key is the latest it can be.
    /// `None` keeps the time known, and is refused where there is none
    pub fn approve_older(
        &mut self,
        signing: PublicKeyHex,
        replaced_at: Option<DateTime<Utc>>,
    ) -> Result<(), BadApproval> {
        if self.current.signing() == signing {
            return Err(BadApproval::Current);
        }
        signing
            .to_verifying_key()
            .map_err(|_| BadApproval::BadKey)?;
        let known = self.earlier().find(|r| r.signing == signing).copied();
        let replaced_at = replaced_at
            .or(known.map(|r| r.replaced_at))
            .ok_or(BadApproval::NoTime)?;
        self.retired.retain(|r| r.signing != signing);
        self.set_aside.retain(|r| r.signing != signing);
        self.retired.push(RetiredKey {
            signing,
            encryption: known.and_then(|r| r.encryption),
            replaced_at,
        });
        Ok(())
    }

    /// `key` isn't the friend's, by the word of somebody who asked them outside
    /// Agora: nothing it signs counts from here on, however it is dated, whether or
    /// not it was one of theirs before. Refused for the current one, which only
    /// another takes the place of ([`Self::approve`])
    pub fn refuse(&mut self, key: RetiredKey) -> Result<(), BadApproval> {
        if self.current.signing() == key.signing {
            return Err(BadApproval::Current);
        }
        let known = self.earlier().find(|r| r.signing == key.signing).copied();
        self.retired.retain(|r| r.signing != key.signing);
        self.set_aside.retain(|r| r.signing != key.signing);
        self.set_aside.push(known.unwrap_or(key));
        Ok(())
    }

    /// An agent's encryption key is `key` from here on: one that was
    /// [`SealTo::Changed`] or [`SealTo::Returned`], taken by whoever may. Refused
    /// for an operator poster, whose key is approved whole ([`Self::approve`])
    pub fn accept_sealed_to(
        &mut self,
        key: PublicKeyHex,
    ) -> Result<(), BadApproval> {
        if !matches!(self.current, FriendKey::Agent { .. }) {
            return Err(BadApproval::AnotherKind);
        }
        usable_x25519(key)?;
        self.sealed_to.retain(|k| *k != key);
        self.sealed_to.push(key);
        Ok(())
    }

    /// `agent`'s key is `key`, and nothing else is known of it
    pub(crate) fn of(agent: AgentId, key: FriendKey) -> Self {
        Self::starting(agent, key)
    }

    fn starting(agent: AgentId, key: FriendKey) -> Self {
        Self {
            agent,
            current: key,
            retired: Vec::new(),
            set_aside: Vec::new(),
            sealed_to: Vec::new(),
        }
    }

    /// The keys that were followed and aren't in use
    fn earlier(&self) -> impl Iterator<Item = &RetiredKey> {
        self.retired.iter().chain(&self.set_aside)
    }

    fn retired(&self, key: &FriendKey) -> Option<RetiredKey> {
        self.earlier().find(|r| r.signing == key.signing()).copied()
    }

    /// The key to seal to in `served`, whose signing key is [`Self::current`].
    /// Only the first ever seen is remembered
    fn sealing(&mut self, served: &EncryptionKeyResponse) -> SealTo {
        let Some(key) = served
            .verified()
            .map(|key| PublicKeyHex::from(*key.as_bytes()))
        else {
            return SealTo::None;
        };
        if matches!(self.current, FriendKey::Operator { .. }) {
            return SealTo::Known(key);
        }
        match self.sealed_to.last() {
            Some(last) if *last == key => SealTo::Known(key),
            Some(_) if self.sealed_to.contains(&key) => {
                SealTo::Returned { offered: key }
            }
            Some(_) => SealTo::Changed(key),
            None => {
                self.sealed_to.push(key);
                SealTo::First(key)
            }
        }
    }

    /// This, after as many of `links` as are one line from [`Self::current`], in
    /// order, each signed by both its keys; and what is wrong with the next
    fn walk(&self, links: &[KeyLink]) -> (Self, Result<(), NotLinked>) {
        let mut at = self.clone();
        for link in links {
            if let Err(why) = at.step(link) {
                return (at, Err(why));
            }
        }
        (at, Ok(()))
    }

    fn step(&mut self, link: &KeyLink) -> Result<(), NotLinked> {
        if link.agent() != self.agent {
            return Err(NotLinked::AnotherAccount);
        }
        let (old, new) = link.verified()?;
        if old != RetiredKey::new(self.current, old.replaced_at) {
            return Err(NotLinked::OutOfOrder);
        }
        // A key is never used again, nor half of it: one that comes back would
        // undo the replacement that ended it
        if new.shares_a_half(self.current.halves())
            || self.earlier().any(|r| new.shares_a_half(r.halves()))
        {
            return Err(NotLinked::Returned);
        }
        self.retired.push(old);
        self.current = new;
        Ok(())
    }

    /// What `answer` means, asked with [`Self::current`]'s signing key as the
    /// one to start from. It trusts nothing in the answer but what a known key
    /// signed for
    pub fn follow(&self, answer: &FriendKeyResponse) -> Followed {
        if answer.agent_id != self.agent {
            return Followed::NotLinked {
                known: self.clone(),
                why: NotLinked::AnotherAccount,
                offered: None,
            };
        }
        let read = &answer.links[..answer.links.len().min(MAX_KEY_LINKS)];
        let cut = answer.more || read.len() < answer.links.len();
        // First what the links prove, which no key offered changes
        let (mut known, line) = self.walk(read);
        let moved = known.current != self.current;
        let offered = match &answer.key {
            None => None,
            Some(served) => {
                let key = match FriendKey::offered(served) {
                    _ if served.agent_id != self.agent => {
                        Err(NotLinked::AnotherAccount)
                    }
                    Some(key) if key.same_kind(&self.current) => Ok(key),
                    Some(_) => Err(NotLinked::AnotherKind),
                    None => Err(NotLinked::BadKey),
                };
                match key {
                    Ok(key) => Some((key, served)),
                    Err(why) => {
                        return Followed::NotLinked {
                            known,
                            why,
                            offered: None,
                        };
                    }
                }
            }
        };
        let to = match offered {
            Some((key, _)) if known.retired(&key).is_some() => {
                let old = known.retired(&key).expect("just found");
                return Followed::Earlier { old, known };
            }
            // Reached: what else is in the list doesn't matter
            Some((key, served)) if key == known.current => {
                if let Err(why) = line {
                    tracing::warn!(agent = %self.agent, %why, "links past a friend's key that don't verify");
                }
                known.sealing(served)
            }
            _ => match line {
                Err(why) => {
                    if !moved
                        && let Some((key, _)) = offered
                        && let Some(old) = self.leads_here(key, read)
                    {
                        return Followed::Earlier { old, known };
                    }
                    return Followed::NotLinked {
                        known,
                        why,
                        offered: offered.map(|(key, _)| key),
                    };
                }
                Ok(()) if cut && moved => return Followed::Cut(known),
                Ok(()) if cut => return Followed::Withheld(known),
                Ok(()) => match offered {
                    Some((key, _)) => {
                        return Followed::NotLinked {
                            known,
                            why: NotLinked::NoLink,
                            offered: Some(key),
                        };
                    }
                    None => SealTo::None,
                },
            },
        };
        match moved {
            true => Followed::Linked(known, to),
            false => Followed::Unchanged(known, to),
        }
    }

    /// `offered`, if `links` lead the other way round: from it to the key known,
    /// or past it
    fn leads_here(
        &self,
        offered: FriendKey,
        links: &[KeyLink],
    ) -> Option<RetiredKey> {
        let (at, _) = Self::starting(self.agent, offered).walk(links);
        (at.current == self.current || at.retired(&self.current).is_some())
            .then(|| at.retired(&offered))
            .flatten()
    }

    /// Whose a message is that `key` signed, dated `sent_at` in Unix seconds
    /// (the time the signature covers, [`envelope`](crate::envelope)). A retired
    /// key's counts up to [`RETIRED_KEY_GRACE`] after its replacement, that
    /// second included
    pub fn signer(&self, key: &PublicKeyHex, sent_at: i64) -> MessageSigner {
        if self.current.signing() == *key {
            return MessageSigner::Current;
        }
        match self.retired.iter().find(|r| r.signing == *key) {
            None if self.set_aside.iter().any(|r| r.signing == *key) => {
                MessageSigner::SetAside
            }
            None => MessageSigner::Unknown,
            Some(&RetiredKey { replaced_at, .. }) => {
                let until = replaced_at.timestamp() + RETIRED_KEY_GRACE;
                match sent_at <= until {
                    true => MessageSigner::Retired { replaced_at },
                    false => MessageSigner::AfterReplacement { replaced_at },
                }
            }
        }
    }
}

/// Refused where nothing sealed to `key` would be secret
fn usable_x25519(key: PublicKeyHex) -> Result<(), BadApproval> {
    let key = EncryptionPublicKey::from(*key.as_bytes());
    match crate::envelope::is_low_order(&key) {
        true => Err(BadApproval::BadKey),
        false => Ok(()),
    }
}

/// What an owner's own list of keys shows ([`PortalDmKeys::own_keys`])
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum OwnKeys {
    /// No key is in use
    NoneInUse,
    /// From the one in use back to `first`, each key was signed for by the one
    /// before it. That is all it shows: not that `first` is the owner's, nor any
    /// key its private half was given to. `began` is what Agora says of where it
    /// came from, and a page always shows it
    /// ([`PortalDmKeys::own_keys_say`])
    LinkedBackTo {
        first: OperatorDmKeyId,
        began: Began,
    },
    /// The one before `key` didn't sign for it, and it isn't a new start:
    /// somebody may have put it there. The page says so and doesn't use the
    /// key in use, whether that is `key` or one that follows it
    Unvouched {
        key: OperatorDmKeyId,
        why: Unvouched,
    },
}

/// How the first of a line of keys came to be. None of it is proved: a page
/// shows an owner a [`Recorded`](Self::Recorded) start they may not know of
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Began {
    /// The account's log has a set-up, a reset or an unlinked replacement
    Recorded(DmKeyChange),
    /// Agora lists no link for it or for any key before it. A key from before
    /// there were links reads so, and so does one put there while there are none
    BeforeLinks,
    /// The history was cut before it
    /// ([`history_left_out`](PortalDmKeys::history_left_out)), so the list
    /// doesn't say
    HistoryCut,
}

/// Why a key in the owner's list isn't vouched for
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unvouched {
    #[error("the key before it didn't sign for it")]
    NoLink,
    #[error("{0}")]
    BadLink(SuccessionError),
    #[error("the key before it isn't listed")]
    NothingBefore,
    #[error("it isn't the newest key listed, or not the only one in use")]
    NotNewest,
}

impl PortalDmKeys {
    /// The owner's own check, for `poster`'s list of keys: whether the key in
    /// use was vouched for by the one before it, and that by the one before,
    /// back to one that nothing vouches for. A server can still tell of a reset
    /// that never was, or list no links at all, so what [`Began`] says is for the
    /// owner to recognise
    pub fn own_keys(&self, poster: AgentId) -> OwnKeys {
        let mut in_use = self
            .keys
            .iter()
            .enumerate()
            .filter(|(_, k)| k.retired_at.is_none());
        let Some((place, live)) = in_use.next() else {
            return OwnKeys::NoneInUse;
        };
        let unvouched = |key: &DmKeyGeneration, why| OwnKeys::Unvouched {
            key: key.id,
            why,
        };
        if place != 0 || in_use.next().is_some() {
            return unvouched(live, Unvouched::NotNewest);
        }
        for (i, key) in self.keys.iter().enumerate() {
            let older = &self.keys[i + 1..];
            let Some(link) = &key.link else {
                return match self.began(key, older, key.id == live.id) {
                    Some(began) => OwnKeys::LinkedBackTo {
                        first: key.id,
                        began,
                    },
                    None => unvouched(key, Unvouched::NoLink),
                };
            };
            let Some(before) = older.first() else {
                return unvouched(key, Unvouched::NothingBefore);
            };
            if let Err(why) = link.links(poster, &before.public, &key.public) {
                return unvouched(key, Unvouched::BadLink(why));
            }
        }
        unreachable!("the oldest key has no link or nothing before it")
    }

    /// How `key`, which has no link, began a line, if it did
    fn began(
        &self,
        key: &DmKeyGeneration,
        older: &[DmKeyGeneration],
        live: bool,
    ) -> Option<Began> {
        let made = self.key_change(key.id);
        if let Some(change) = made
            && matches!(
                change.made,
                DmKeyMade::SetUp | DmKeyMade::Reset | DmKeyMade::Unlinked
            )
        {
            return Some(Began::Recorded(change.clone()));
        }
        if older.iter().all(|k| k.link.is_none()) {
            return Some(Began::BeforeLinks);
        }
        // The key in use always has its entry
        (made.is_none() && !live && self.history_left_out > 0)
            .then_some(Began::HistoryCut)
    }
}

#[cfg(test)]
mod tests;
