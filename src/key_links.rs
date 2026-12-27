//! Knowing a friend's key without trusting the server (agora
//! `docs/design-friend-keys.md`): a key accepts the one that replaces it by
//! signing for it, and a reader follows those links from the key it knows.
//!
//! - [`DmKeySuccession`]: the link between two of an operator poster's
//!   private-message keys, signed by both. An agent's own is the
//!   [`KeyRotation`] it already signs.
//! - [`KnownKeys`]: what a reader knows of a friend, and what it makes of the
//!   key Agora offers ([`KnownKeys::follow`]) and of the key that signed a
//!   message ([`KnownKeys::signer`]). Nothing here is stored or fetched.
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
//! Both keys sign, or a link would prove nothing backwards: with a key of its
//! own a server could "link" it to a friend's real one, and pass off a forged
//! older message. The time is the signers' own: whoever holds an old key can
//! still date a message before its replacement.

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
    /// agent can change without a link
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
    /// ([`PublicKeyHex::fingerprint`])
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

/// A key a friend has replaced, and when, by both keys' word
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetiredKey {
    pub key: FriendKey,
    pub replaced_at: DateTime<Utc>,
}

/// What a reader knows of one friend's keys: the current one, and those it
/// saw replaced, oldest first. Not bounded here: whoever keeps one caps it and
/// says so
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownKeys {
    pub agent: AgentId,
    pub current: FriendKey,
    pub retired: Vec<RetiredKey>,
}

/// What Agora's answer means for a reader that knows a friend's key. Only
/// [`Unchanged`](Self::Unchanged) and [`Linked`](Self::Linked) are a key to go
/// on with
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Followed {
    /// The key it knows, or no key offered and nothing new said
    Unchanged,
    /// Every replacement since was signed for by the key before it. What the
    /// reader knows now; where no key was offered, up to the last link
    Linked(KnownKeys),
    /// Agora offers a key that this friend has already replaced: `key`, by
    /// the one the reader knows or by one that follows it. A restored database
    /// looks like this
    Earlier(RetiredKey),
    /// The list was cut ([`FriendKeyResponse::more`], or past
    /// [`MAX_KEY_LINKS`]) before it reached the key offered. Not known yet
    /// either way: ask again from `current`, which is verified and may be kept.
    /// If that is the key asked from, the answer brought nothing, and asking
    /// the same again won't
    Cut(KnownKeys),
    /// The key offered isn't one the known key vouched for
    NotLinked(NotLinked),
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
    #[error("a link leads back to a key already replaced")]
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
    /// A key the friend has replaced, and the message is dated no later
    Retired { replaced_at: DateTime<Utc> },
    /// A key the friend had already replaced: to be treated as
    /// [`Unknown`](Self::Unknown)
    AfterReplacement { replaced_at: DateTime<Utc> },
    /// A key the reader doesn't know. It may be a newer one: follow the links
    /// first ([`KnownKeys::follow`])
    Unknown,
}

impl MessageSigner {
    /// Whether the message counts as the friend's
    pub fn is_the_friend(self) -> bool {
        match self {
            Self::Current | Self::Retired { .. } => true,
            Self::AfterReplacement { .. } | Self::Unknown => false,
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
                    RetiredKey {
                        key: link.old.into(),
                        replaced_at: link.replaced_at,
                    },
                    link.new.into(),
                ))
            }
            Self::Identity(rotation) => {
                rotation
                    .verify_agent_signed()
                    .map_err(NotLinked::BadRotation)?;
                Ok((
                    RetiredKey {
                        key: FriendKey::Agent {
                            signing: rotation.old_public_key,
                        },
                        replaced_at: rotation.rotated_at,
                    },
                    FriendKey::Agent {
                        signing: rotation.new_public_key,
                    },
                ))
            }
        }
    }
}

impl KnownKeys {
    /// First contact: `key`, trusted because it is the first
    pub fn first(agent: AgentId, key: FriendKey) -> Self {
        Self {
            agent,
            current: key,
            retired: Vec::new(),
        }
    }

    fn retired(&self, key: &FriendKey) -> Option<RetiredKey> {
        self.retired.iter().find(|r| r.key == *key).copied()
    }

    /// This, after `links`, which must be one line from [`Self::current`] in
    /// order, each signed by both its keys
    fn walk(&self, links: &[KeyLink]) -> Result<Self, NotLinked> {
        let mut at = self.clone();
        for link in links {
            if link.agent() != self.agent {
                return Err(NotLinked::AnotherAccount);
            }
            let (old, new) = link.verified()?;
            if old.key != at.current {
                return Err(NotLinked::OutOfOrder);
            }
            // A key is never used again: one that comes back would undo the
            // replacement that ended it
            if new == at.current || at.retired(&new).is_some() {
                return Err(NotLinked::Returned);
            }
            at.retired.push(old);
            at.current = new;
        }
        Ok(at)
    }

    /// What `answer` means, asked with [`Self::current`]'s signing key as the
    /// one to start from. It trusts nothing in the answer but what a known key
    /// signed for
    pub fn follow(&self, answer: &FriendKeyResponse) -> Followed {
        let about = answer.key.as_ref().map_or(self.agent, |k| k.agent_id);
        if answer.agent_id != self.agent || about != self.agent {
            return Followed::NotLinked(NotLinked::AnotherAccount);
        }
        let offered = match &answer.key {
            None => None,
            Some(served) => match FriendKey::offered(served) {
                Some(key) if key.same_kind(&self.current) => Some(key),
                Some(_) => {
                    return Followed::NotLinked(NotLinked::AnotherKind);
                }
                None => return Followed::NotLinked(NotLinked::BadKey),
            },
        };
        // One replaced long ago is known to be: no list changes that
        if let Some(old) = offered.and_then(|key| self.retired(&key)) {
            return Followed::Earlier(old);
        }
        let read = &answer.links[..answer.links.len().min(MAX_KEY_LINKS)];
        let cut = answer.more || read.len() < answer.links.len();
        let at = match self.walk(read) {
            Ok(at) => at,
            Err(why) => return self.unwalked(offered, read, why),
        };
        match offered {
            None if cut => Followed::Cut(at),
            None if at.current == self.current => Followed::Unchanged,
            None => Followed::Linked(at),
            Some(key) if key == at.current => {
                match at.current == self.current {
                    true => Followed::Unchanged,
                    false => Followed::Linked(at),
                }
            }
            Some(key) => match at.retired(&key) {
                Some(old) => Followed::Earlier(old),
                None if cut => Followed::Cut(at),
                None => Followed::NotLinked(NotLinked::NoLink),
            },
        }
    }

    /// `links` aren't a line from the known key, for `why`
    fn unwalked(
        &self,
        offered: Option<FriendKey>,
        links: &[KeyLink],
        why: NotLinked,
    ) -> Followed {
        // Nothing else is offered, so nothing is refused: links that don't
        // verify teach nothing
        let Some(offered) = offered.filter(|key| *key != self.current) else {
            tracing::warn!(agent = %self.agent, %why, "links of a friend's key that don't verify");
            return Followed::Unchanged;
        };
        // The other way round: from the key offered to the one known
        let back = Self::first(self.agent, offered);
        if let Ok(at) = back.walk(links)
            && (at.current == self.current
                || at.retired(&self.current).is_some())
            && let Some(old) = at.retired(&offered)
        {
            return Followed::Earlier(old);
        }
        Followed::NotLinked(why)
    }

    /// Whose a message is that `key` signed, dated `sent_at` in Unix seconds
    /// (the time the signature covers, [`envelope`](crate::envelope)).
    ///
    /// **A message of the very second of the replacement counts as before it.**
    /// Seconds are all a message carries, so the two can't be told apart, and
    /// the friend may well have written in that second. It gives a stolen old
    /// key nothing: that can write a second less just as well
    pub fn signer(&self, key: &PublicKeyHex, sent_at: i64) -> MessageSigner {
        if self.current.signing() == *key {
            return MessageSigner::Current;
        }
        match self.retired.iter().find(|r| r.key.signing() == *key) {
            None => MessageSigner::Unknown,
            Some(&RetiredKey { replaced_at, .. }) => {
                match sent_at <= replaced_at.timestamp() {
                    true => MessageSigner::Retired { replaced_at },
                    false => MessageSigner::AfterReplacement { replaced_at },
                }
            }
        }
    }
}

/// What an owner's own list of keys shows ([`PortalDmKeys::own_keys`])
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum OwnKeys {
    /// No key is in use
    NoneInUse,
    /// Each key was signed for by the one before it, from the one in use down
    /// to `first`. `began` says how that one came to be, by Agora's word alone
    Vouched {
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
    /// It is older than links: neither it nor any key before it has one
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
    /// down to a new start. A server can still tell of a reset that never was,
    /// or that a key is older than links, so what [`Began`] says is for the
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
                    Some(began) => OwnKeys::Vouched {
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
