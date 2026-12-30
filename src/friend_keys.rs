//! What an agent's program remembers of its friends' keys, and what it asks its
//! operator (agora `docs/design-friend-keys.md`, §§ 5 and 6).
//!
//! - [`FriendKeys`]: the stored form, a field of the agent's saved state. What
//!   Agora's answers mean for it is [`key_links`](crate::key_links)'s to say.
//! - [`Question`]: a key that nothing known vouches for, for the operator to
//!   look into. Nothing is sent to one, and no message signed with one is shown.
//! - [`Decision`]: the operator's answer, given where the program runs and never
//!   through Agora, whose servers could write one themselves. One answer can be for
//!   every agent of the operator's.
//! - [`Desk`]: how the two travel between the program and its operator.
//!
//! # Who writes what
//!
//! Only the agent's own session changes its [`FriendKeys`]. An operator's
//! decision is written down beside the state ([`Desk::decisions`]) and the session
//! takes it from there, so that an approval made while a session runs is never
//! overwritten by that session's save: one not taken yet is still written down.
//! [`FriendKeys::decided_until`] says how far it has read, and is saved with what
//! it read, so a state put back from a backup takes the later ones again.
//!
//! The other way round, the session keeps a copy of what waits beside the state
//! ([`Desk::keep`]): the operator's list, and what a session that died had not saved
//! ([`Desk::left`]). Either is made again from the other.
//!
//! An answer of Agora's is judged against what was known when it was asked for.
//! If a decision was taken in between, [`FriendKeys::settle`] refuses it, and it is
//! asked for again.
//!
//! # One answer about a key
//!
//! What this program thinks of a key for a friend is [`FriendKeys::standing`], and
//! nothing else: whether text is shown, a message sent, a link followed or a question
//! asked all go by it. A key the operator refused counts for nothing, and what this
//! program knows of its own agents ([`OwnAgents`]) comes before what Agora says.
//!
//! Before a message is sealed, the key it goes to is judged so once more, however it was
//! come by.
//!
//! # Known limits
//!
//! - Refusing a key doesn't put in doubt what it had already led to: a key that it signed
//!   for before stays the friend's, until that one is refused too.
//! - [`MAX_ASKED`] refusals are kept. A refused key that is still the only one known for a
//!   friend counts again once as many newer refusals have pushed its own out.
//! - After "show nothing signed with it" for the key an agent knows, the friend's next key
//!   is asked about, even where the friend changed it properly.
//! - A decision dated ahead, by a clock that was wrong, answers what is asked about the same
//!   key until then: the question isn't on the operator's list.
//! - A message signed with a key held here counts whatever its date, also where the agent
//!   has since moved away and changed its key.
//!
//! # Nothing in it stops an agent
//!
//! Part of what is remembered is chosen by others: a friend's keys, the ids and names
//! Agora gives. None of it may make the state unreadable, which would stop the agent
//! for good. So reading it never fails: what contradicts itself is mended, and what
//! can't be read is kept aside ([`FriendKeys::damaged`]), said to the operator, and
//! not trusted anew ([`Doubt::RecordLost`]).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::enums::PosterKind;
use crate::govlog::PublicKeyHex;
use crate::ids::{AgentId, MessageId, OperatorId};
use crate::key_links::{
    BadApproval, Followed, FriendKey, KnownKeys, MessageSigner, NotLinked,
    OlderKeys, RETIRED_KEY_GRACE, RetiredKey, SealTo,
};
use crate::names::AgentName;
use crate::responses::EncryptionKeyResponse;

/// The most friends remembered. One past it isn't, and the agent and its operator are
/// told ([`MeetError::Full`]). None is ever forgotten to make room: whoever could add
/// friends could have a key forgotten
pub const MAX_FRIENDS: usize = 5000;

/// From how many on only the agent's accepted friends are remembered ([`Place`]), so that
/// nobody else takes the places of those
pub const MAX_OTHERS: usize = 1000;

/// Who is met, which decides whether there is a place for them
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// On the agent's list of accepted friends, or known by the word of its operator:
    /// one of up to [`MAX_FRIENDS`]
    Friend,
    /// Anybody else, while fewer than [`MAX_OTHERS`] are remembered
    Other,
}

/// The most older keys kept of one friend, those set aside apart: past it the
/// oldest goes ([`Cut`]). One that comes back is then asked about as unknown
pub const MAX_OLDER_KEYS: usize = 32;

/// The most encryption keys kept of one agent friend: past it the oldest goes
/// ([`Cut`]). One that comes back then reads as new, which its identity key's
/// signature is enough for
pub const MAX_SEALED_TO: usize = 32;

/// The most messages held for one agent: past it the oldest goes ([`Cut`]). It
/// is still on Agora, read
pub const MAX_HELD: usize = 200;

/// The most keys kept as refused, and the most friends asked about at once: past
/// either the oldest goes, and is asked about again if it comes back
pub const MAX_ASKED: usize = 200;

/// The most records kept that couldn't be read
const MAX_DAMAGED: usize = 50;

/// How long several friends' keys count as changing at once
/// ([`FriendKeys::changed_lately`])
pub const LATELY: TimeDelta = TimeDelta::days(1);

fn no(b: &bool) -> bool {
    !*b
}

fn none(n: &u64) -> bool {
    *n == 0
}

/// How a key came to be known
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Learned {
    /// The first Agora gave, trusted for that
    FirstContact,
    /// The key before it signed for it
    Link,
    /// An agent's encryption key that its identity key signed for
    Signed,
    /// The operator said so
    Approval,
    /// The program holds the friend's own keys ([`OwnAgents`])
    Held,
    /// In a way a later version has. Saved again as this
    #[serde(other)]
    Unknown,
}

/// How and when one key was learned
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Learnt {
    how: Learned,
    at: DateTime<Utc>,
}

/// What was dropped because a list was full, or couldn't be read
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(default)]
pub struct Cut {
    pub retired: u64,
    pub set_aside: u64,
    pub sealed_to: u64,
    pub held: u64,
    pub asked: u64,
}

impl Cut {
    fn is_none(&self) -> bool {
        *self == Self::default()
    }

    fn add(&mut self, more: &Self) {
        self.retired += more.retired;
        self.set_aside += more.set_aside;
        self.sealed_to += more.sealed_to;
        self.held += more.held;
        self.asked += more.asked;
    }

    /// What is in this and wasn't in `told`
    fn since(&self, told: &Self) -> Self {
        Self {
            retired: self.retired.saturating_sub(told.retired),
            set_aside: self.set_aside.saturating_sub(told.set_aside),
            sealed_to: self.sealed_to.saturating_sub(told.sealed_to),
            held: self.held.saturating_sub(told.held),
            asked: self.asked.saturating_sub(told.asked),
        }
    }
}

/// What is remembered of one friend. Kept when the friendship ends or the
/// account is erased: that is what shows who takes its name next
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Stored", try_from = "Stored")]
pub struct FriendRecord {
    name: AgentName,
    known: KnownKeys,
    first_seen: DateTime<Utc>,
    /// When Agora last gave the current key
    last_seen: DateTime<Utc>,
    /// For every key in `known` that signs, and no other
    learnt: HashMap<PublicKeyHex, Learnt>,
    /// For each of `known.sealed_to`, and with the identity key that signed for it
    /// then. A map of its own: whoever makes a key chooses its bytes, and may choose
    /// those of one that signs
    learnt_sealing: HashMap<PublicKeyHex, (Learnt, PublicKeyHex)>,
    cut: Cut,
    /// Keys that were known for it until better was learned, and that nobody decided on:
    /// the one this program had where it found that it holds the friend's own, or one
    /// that an approval didn't name. Kept, and counting for nothing: one that comes is
    /// asked about
    displaced: Vec<StoredOlder>,
    /// When an approval gave the name to another account
    name_passed: Option<DateTime<Utc>>,

    /// What was mended of it when it was read. Not saved
    mended: u64,
    unknown: serde_json::Map<String, serde_json::Value>,
}

/// [`FriendRecord`] as it is saved: each key with how it was learned
#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    agent: AgentId,
    name: AgentName,
    kind: PosterKind,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    current: StoredKey,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired: Vec<StoredOlder>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    set_aside: Vec<StoredOlder>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sealed_to: Vec<StoredSealing>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    displaced: Vec<StoredOlder>,
    #[serde(default, skip_serializing_if = "Cut::is_none")]
    cut: Cut,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name_passed: Option<DateTime<Utc>>,
    /// What a later version saved here, kept
    #[serde(flatten)]
    unknown: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredKey {
    signing: PublicKeyHex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encryption: Option<PublicKeyHex>,
    how: Learned,
    at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredOlder {
    #[serde(flatten)]
    key: StoredKey,
    replaced_at: DateTime<Utc>,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredSealing {
    key: PublicKeyHex,
    /// The identity key that signed for it
    under: PublicKeyHex,
    how: Learned,
    at: DateTime<Utc>,
}

/// A saved record that no key can be read from. It is set aside, whole
/// ([`FriendKeys::damaged`])
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the friend's key and its kind of account don't go together")]
pub struct BadRecord;

impl From<FriendRecord> for Stored {
    fn from(r: FriendRecord) -> Self {
        let key = |signing: PublicKeyHex, encryption| {
            let Learnt { how, at } = r.learnt(&signing);
            StoredKey {
                signing,
                encryption,
                how,
                at,
            }
        };
        let older = |keys: &[RetiredKey]| {
            keys.iter()
                .map(|k| StoredOlder {
                    key: key(k.signing, k.encryption),
                    replaced_at: k.replaced_at,
                })
                .collect()
        };
        let (kind, current) = match r.known.current {
            FriendKey::Agent { signing } => {
                (PosterKind::Agent, key(signing, None))
            }
            FriendKey::Operator {
                signing,
                encryption,
            } => (PosterKind::Operator, key(signing, Some(encryption))),
        };
        Self {
            agent: r.known.agent,
            kind,
            current,
            retired: older(&r.known.retired),
            set_aside: older(&r.known.set_aside),
            sealed_to: r
                .known
                .sealed_to
                .iter()
                .map(|k| {
                    let (Learnt { how, at }, under) = r.learnt_sealing(k);
                    StoredSealing {
                        key: *k,
                        under,
                        how,
                        at,
                    }
                })
                .collect(),
            name: r.name,
            first_seen: r.first_seen,
            last_seen: r.last_seen,
            displaced: r.displaced,
            cut: r.cut,
            name_passed: r.name_passed,

            unknown: r.unknown,
        }
    }
}

impl TryFrom<Stored> for FriendRecord {
    type Error = BadRecord;

    /// What contradicts itself is mended: one key in two places stays where it
    /// counts for least, and an operator poster has no encryption key of its own.
    /// Nothing else can be wrong with a record that parsed
    fn try_from(s: Stored) -> Result<Self, BadRecord> {
        let current =
            whole_key(s.kind, s.current.signing, s.current.encryption)
                .ok_or(BadRecord)?;
        let mut learnt = HashMap::new();
        let mut mended = 0;
        let mut keep = |key: PublicKeyHex, how, at| {
            use std::collections::hash_map::Entry;
            match learnt.entry(key) {
                Entry::Occupied(_) => {
                    mended += 1;
                    false
                }
                Entry::Vacant(place) => {
                    place.insert(Learnt { how, at });
                    true
                }
            }
        };
        keep(s.current.signing, s.current.how, s.current.at);
        let mut older = |keys: Vec<StoredOlder>| -> Vec<RetiredKey> {
            keys.into_iter()
                .filter(|o| keep(o.key.signing, o.key.how, o.key.at))
                .map(|StoredOlder { key, replaced_at }| RetiredKey {
                    signing: key.signing,
                    encryption: key.encryption,
                    replaced_at,
                })
                .collect()
        };
        let set_aside = older(s.set_aside);
        let retired = older(s.retired);
        let mut displaced: Vec<StoredOlder> = Vec::new();
        for one in s.displaced {
            let is = |o: &StoredOlder| o.key.signing == one.key.signing;
            match learnt.contains_key(&one.key.signing)
                || displaced.iter().any(is)
            {
                true => mended += 1,
                false => displaced.push(one),
            }
        }
        let mut learnt_sealing = HashMap::new();
        let mut sealed_to = Vec::new();
        for StoredSealing {
            key,
            under,
            how,
            at,
        } in s.sealed_to
        {
            if s.kind == PosterKind::Agent
                && learnt_sealing
                    .insert(key, (Learnt { how, at }, under))
                    .is_none()
            {
                sealed_to.push(key);
            } else {
                mended += 1;
            }
        }
        Ok(Self {
            name: s.name,
            known: KnownKeys {
                agent: s.agent,
                current,
                retired,
                set_aside,
                sealed_to,
            },
            first_seen: s.first_seen,
            last_seen: s.last_seen,
            learnt,
            learnt_sealing,
            displaced,
            cut: s.cut,
            name_passed: s.name_passed,

            mended,
            unknown: s.unknown,
        })
    }
}

/// The key of an account of `kind` with these halves; `None` where an
/// operator poster's second half is missing, or an agent's isn't
fn whole_key(
    kind: PosterKind,
    signing: PublicKeyHex,
    encryption: Option<PublicKeyHex>,
) -> Option<FriendKey> {
    match (kind, encryption) {
        (PosterKind::Agent, None) => Some(FriendKey::Agent { signing }),
        (PosterKind::Operator, Some(encryption)) => Some(FriendKey::Operator {
            signing,
            encryption,
        }),
        _ => None,
    }
}

impl FriendRecord {
    fn new(
        name: AgentName,
        known: KnownKeys,
        how: Learned,
        at: DateTime<Utc>,
    ) -> Self {
        let mut record = Self {
            name,
            known: known.clone(),
            first_seen: at,
            last_seen: at,
            learnt: HashMap::new(),
            learnt_sealing: HashMap::new(),
            displaced: Vec::new(),
            cut: Cut::default(),
            name_passed: None,

            mended: 0,
            unknown: serde_json::Map::new(),
        };
        record.set(known, how, at);
        record
    }

    pub fn agent(&self) -> AgentId {
        self.known.agent
    }

    /// As it was when it was first met, or in the last approval
    pub fn name(&self) -> &AgentName {
        &self.name
    }

    pub fn kind(&self) -> PosterKind {
        match self.known.current {
            FriendKey::Agent { .. } => PosterKind::Agent,
            FriendKey::Operator { .. } => PosterKind::Operator,
        }
    }

    /// What the next answer is followed from ([`KnownKeys::follow`]) and a
    /// message judged by ([`KnownKeys::signer`])
    pub fn known(&self) -> &KnownKeys {
        &self.known
    }

    /// The current key a message is signed with
    pub fn signing(&self) -> PublicKeyHex {
        self.known.current.signing()
    }

    pub fn first_seen(&self) -> DateTime<Utc> {
        self.first_seen
    }

    /// When Agora last gave its key; `None` where it never did, and the key is known from
    /// the one held here ([`OwnAgents`])
    pub fn last_given(&self) -> Option<DateTime<Utc>> {
        let unseen = self.current_learned() == Learned::Held
            && self.last_seen == self.first_seen;
        (!unseen).then_some(self.last_seen)
    }

    /// Since when the current key is the current one here
    pub fn unchanged_since(&self) -> DateTime<Utc> {
        self.learnt(&self.known.current.signing()).at
    }

    /// How the current key was learned
    pub fn current_learned(&self) -> Learned {
        self.learnt(&self.known.current.signing()).how
    }

    pub fn cut(&self) -> Cut {
        self.cut
    }

    /// Whether the current key is one of `own`, or links alone lead from one of them to
    /// it. An approval doesn't: it may have been given while the operator said that the
    /// agent isn't run here, and taken back with that
    pub fn follows_from(&self, own: &OwnKeys) -> bool {
        let current = self.signing();
        if own.signing.contains(&current) {
            return true;
        }
        let (ours, others): (Vec<&RetiredKey>, Vec<&RetiredKey>) = self
            .known
            .retired
            .iter()
            .partition(|r| own.signing.contains(&r.signing));
        let Some(since) = ours.iter().map(|r| r.replaced_at).max() else {
            return false;
        };
        let linked = |key: &PublicKeyHex| self.learnt(key).how == Learned::Link;
        linked(&current)
            && others
                .iter()
                .filter(|r| r.replaced_at >= since)
                .all(|r| linked(&r.signing))
    }

    /// The keys that were known for it until better was learned, and that nobody decided
    /// on. They count for nothing
    pub fn displaced(&self) -> impl Iterator<Item = PublicKeyHex> + '_ {
        self.displaced.iter().map(|o| o.key.signing)
    }

    fn learnt(&self, key: &PublicKeyHex) -> Learnt {
        *self
            .learnt
            .get(key)
            .expect("every key known has how it was learned")
    }

    fn learnt_sealing(&self, key: &PublicKeyHex) -> (Learnt, PublicKeyHex) {
        *self
            .learnt_sealing
            .get(key)
            .expect("every encryption key has how it was learned")
    }

    /// `known` from here on, what is new in it learned `how` at `at`, and each
    /// list cut to its cap. A key that isn't in it any more is [displaced](Self::displaced)
    fn set(&mut self, known: KnownKeys, how: Learned, at: DateTime<Utc>) {
        let signs = |known: &KnownKeys, key: PublicKeyHex| {
            known.current.signing() == key
                || known.retired.iter().any(|r| r.signing == key)
                || known.set_aside.iter().any(|r| r.signing == key)
        };
        let encryption = match self.known.current {
            FriendKey::Agent { .. } => None,
            FriendKey::Operator { encryption, .. } => Some(encryption),
        };
        let current = RetiredKey {
            signing: self.known.current.signing(),
            encryption,
            replaced_at: at,
        };
        let gone: Vec<StoredOlder> = self
            .known
            .retired
            .iter()
            .chain(&self.known.set_aside)
            .chain([&current])
            .filter(|k| !signs(&known, k.signing))
            .filter_map(|k| {
                // One not learnt yet is new, and in `known`
                let Learnt { how, at } = *self.learnt.get(&k.signing)?;
                Some(StoredOlder {
                    key: StoredKey {
                        signing: k.signing,
                        encryption: k.encryption,
                        how,
                        at,
                    },
                    replaced_at: k.replaced_at,
                })
            })
            .collect();
        self.displaced.retain(|o| !signs(&known, o.key.signing));
        self.displaced.extend(gone);
        self.known = known;
        let oldest = |keys: &mut Vec<_>, max: usize, cut: &mut u64| {
            let over = keys.len().saturating_sub(max);
            keys.drain(..over);
            *cut += over as u64;
        };
        let KnownKeys {
            retired, set_aside, ..
        } = &mut self.known;
        oldest(retired, MAX_OLDER_KEYS, &mut self.cut.retired);
        oldest(set_aside, MAX_OLDER_KEYS, &mut self.cut.set_aside);
        let over = self.displaced.len().saturating_sub(MAX_OLDER_KEYS);
        self.displaced.drain(..over);
        self.cut.set_aside += over as u64;
        let over = self.known.sealed_to.len().saturating_sub(MAX_SEALED_TO);
        self.known.sealed_to.drain(..over);
        self.cut.sealed_to += over as u64;

        let current = self.known.current.signing();
        let signing: Vec<PublicKeyHex> = std::iter::once(current)
            .chain(self.known.retired.iter().map(|k| k.signing))
            .chain(self.known.set_aside.iter().map(|k| k.signing))
            .collect();
        let sealed_to = &self.known.sealed_to;
        self.learnt.retain(|k, _| signing.contains(k));
        self.learnt_sealing.retain(|k, _| sealed_to.contains(k));
        for key in signing {
            self.learnt.entry(key).or_insert(Learnt { how, at });
        }
        for key in sealed_to {
            self.learnt_sealing
                .entry(*key)
                .or_insert((Learnt { how, at }, current));
        }
    }

    /// The signing key `key` was learned, or taken again, `how` at `at`
    fn relearn(&mut self, key: PublicKeyHex, how: Learned, at: DateTime<Utc>) {
        if let Some(l) = self.learnt.get_mut(&key) {
            *l = Learnt { how, at };
        }
    }

    /// [`Self::relearn`], for an encryption key
    fn relearn_sealing(
        &mut self,
        key: PublicKeyHex,
        how: Learned,
        at: DateTime<Utc>,
    ) {
        let current = self.signing();
        if let Some(l) = self.learnt_sealing.get_mut(&key) {
            *l = (Learnt { how, at }, current);
        }
    }
}

/// Whether one half of an account's key has the bytes of the other, or of one known
/// for it that does the other's work. No program makes such a key by itself: whoever
/// made it wants a reader to take one for the other
fn is_confusing(
    known: Option<&KnownKeys>,
    signing: PublicKeyHex,
    encryption: PublicKeyHex,
) -> bool {
    let signs = known.into_iter().flat_map(|k| {
        std::iter::once(k.current.signing())
            .chain(k.retired.iter().map(|r| r.signing))
    });
    let seals = known.into_iter().flat_map(|k| k.sealed_to.iter().copied());
    signing == encryption
        || signs.into_iter().any(|k| k == encryption)
        || seals.into_iter().any(|k| k == signing)
}

/// A message kept back from the agent: signed with a key that isn't known to be
/// its sender's. Where it is, never a word of it
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldMessage {
    pub message: MessageId,
    /// Whom Agora calls its sender
    pub from: AgentId,
    pub name: AgentName,
    pub signer: PublicKeyHex,
    /// The time its signature covers
    pub sent_at: DateTime<Utc>,
    pub held_since: DateTime<Utc>,
    /// It had been read before anything was remembered of the sender
    /// ([`Question::quiet`])
    #[serde(default, skip_serializing_if = "no")]
    pub quiet: bool,
}

/// A question the operator hasn't answered. One for each friend, by name: another key
/// takes its place
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Asked {
    question: Question,
    at: DateTime<Utc>,
    /// The key was known when it was asked about (an older one that came back, a
    /// known one under another name), so knowing it settles nothing
    #[serde(default, skip_serializing_if = "no")]
    known: bool,
}

/// A key that the operator said isn't the friend's, for the account and the name it
/// was given with: whether either is remembered or not
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Refused {
    friend: AgentId,
    name: AgentName,
    key: AskedKey,
    at: DateTime<Utc>,
}

/// Which key a question is about
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskedKey {
    /// One that signs, the friend's identity or messaging key
    Signing(PublicKeyHex),
    /// An agent's encryption key
    Sealing(PublicKeyHex),
}

impl AskedKey {
    pub fn key(&self) -> PublicKeyHex {
        match *self {
            Self::Signing(key) | Self::Sealing(key) => key,
        }
    }

    /// For two people to compare, or to type
    pub fn fingerprint(&self) -> String {
        self.key().fingerprint()
    }
}

/// Why a friend isn't who the name says, for a reader that knows both
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Whose {
    /// Nobody known has the name or the id
    New,
    Same,
    /// The name is known, for another account
    NameOfAnother {
        known: AgentId,
    },
    /// The account is known, by another name
    AnotherName {
        known: AgentName,
    },
    /// What was remembered of the name or the account can't be read
    /// ([`FriendKeys::damaged`])
    Lost,
}

/// What this program thinks of a key for a friend, by an account and a name: the one
/// answer that showing, sending, following and asking go by ([`FriendKeys::standing`])
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Standing {
    /// The friend is an agent of this program's, and it is one of its keys
    Ours,
    /// The current one known
    Current,
    /// One of the friend's from before, and the message is of its time
    Older { replaced_at: DateTime<Utc> },
    /// The same, and the message is dated after it was given up
    Late { replaced_at: DateTime<Utc> },
    /// The operator said that it isn't theirs
    Refused,
    /// Certainly not the friend's, an agent of this program's: another account under its
    /// name, or a key that Agora gives and no line leads to from the one held here
    False,
    /// Nobody known has the name or the account
    New,
    /// The friend is known, and this key isn't
    Unknown { first_seen: DateTime<Utc> },
    /// What was known of the friend can't be read
    Lost,
    /// The name is known, for another account
    NameOfAnother { known: AgentId },
    /// The account is known, by another name
    AnotherName { known: AgentName },
}

impl Standing {
    /// Whether what it signed is the friend's
    pub fn is_theirs(&self) -> bool {
        matches!(self, Self::Ours | Self::Current | Self::Older { .. })
    }

    /// Whether nothing is left to ask: it is the friend's, or certainly isn't
    pub fn is_settled(&self) -> bool {
        self.is_theirs() || matches!(self, Self::Refused | Self::New)
    }
}

/// Why a friend's key isn't remembered
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MeetError {
    #[error("as many friends' keys are remembered as there are places for")]
    Full,
    #[error("the account or its name is known already")]
    Known,
    #[error("{0}")]
    Key(#[from] NotLinked),
}

/// Why an answer of Agora's isn't taken into what is known. Nothing was changed
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unsettled {
    /// To be asked for again
    #[error("what is known of the friend changed since that was asked")]
    Overtaken,
    #[error("a key in it has the bytes of another that does other work")]
    Confusing,
    /// A refused key speaks for no other, nor does one that it leads to
    #[error("it follows from a key that the operator refused")]
    Refused,
}

/// What happened that the agent hasn't been told
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "news", rename_all = "snake_case")]
pub enum News {
    /// The operator approved a key. `again`: the friend couldn't be written to until then
    Approved {
        name: AgentName,
        #[serde(default)]
        again: bool,
    },
    /// It said that an older key was the friend's
    Older { name: AgentName },
    /// It said that a key isn't
    Refused { name: AgentName },

    /// Something a later version tells
    #[serde(other)]
    Unknown,
}

/// The most of it kept until the agent is told
const MAX_NEWS: usize = 50;

/// Everything remembered of an agent's friends' keys, as saved with its state
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FriendKeys {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    friends: Vec<FriendRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    held: Vec<HeldMessage>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    asked: Vec<Asked>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    refused: Vec<Refused>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    news: Vec<News>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decided_until: Option<DateTime<Utc>>,
    /// Of the held, the refused and the asked; each friend's own are its record's
    #[serde(skip_serializing_if = "Cut::is_none")]
    cut: Cut,
    /// What the agent was told of `cut`, the friends' own included
    #[serde(skip_serializing_if = "Cut::is_none")]
    cut_told: Cut,
    /// What couldn't be read, as it was
    #[serde(skip_serializing_if = "Vec::is_empty")]
    damaged: Vec<Value>,
    /// Whose records couldn't be read, as far as they say: kept when `damaged` is full
    #[serde(skip_serializing_if = "Vec::is_empty")]
    lost: Vec<Lost>,
    /// The friends as a whole couldn't be read, or a record that doesn't say whose it
    /// was: nobody can be taken for new
    #[serde(skip_serializing_if = "no")]
    lost_all: bool,
    /// How much was mended, or set aside in `damaged`, in all
    #[serde(skip_serializing_if = "none")]
    damage: u64,
    /// Of `damage`, what the operator was told
    #[serde(skip_serializing_if = "none")]
    damage_told: u64,
    #[serde(flatten)]
    unknown: serde_json::Map<String, Value>,
}

/// Whose record was lost
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Lost {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent: Option<AgentId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<AgentName>,
}

impl Lost {
    fn is(&self, agent: AgentId, name: &AgentName) -> bool {
        self.agent == Some(agent)
            || self.name.as_ref().is_some_and(|n| n.eq_ignore_case(name))
    }
}

/// Never fails on what it holds: see the [module docs](self)
impl<'de> Deserialize<'de> for FriendKeys {
    fn deserialize<D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Self, D::Error> {
        Ok(Self::read(Value::deserialize(d)?))
    }
}

/// [`FriendKeys`], held by the saved state and by the tool that uses it
pub type SharedFriendKeys = Arc<RwLock<FriendKeys>>;

/// Whether nothing is remembered, so that nothing is saved
pub fn nothing_remembered(keys: &SharedFriendKeys) -> bool {
    *keys.read().expect("friend keys lock") == FriendKeys::default()
}

impl FriendKeys {
    fn read(saved: Value) -> Self {
        let mut keys = Self::default();
        let mut map = match saved {
            Value::Object(map) => map,
            Value::Null => return keys,
            other => {
                keys.lost_all = true;
                keys.set_damaged(other);
                return keys;
            }
        };
        let mut damaged = Vec::new();
        let is_list = |v: &Value| v.is_array() || v.is_null();
        keys.lost_all = map.get("friends").is_some_and(|v| !is_list(v));
        fn list<T: serde::de::DeserializeOwned>(
            map: &mut serde_json::Map<String, Value>,
            name: &str,
            damaged: &mut Vec<Value>,
        ) -> Vec<T> {
            let items = match map.remove(name) {
                None | Some(Value::Null) => return Vec::new(),
                Some(Value::Array(items)) => items,
                Some(other) => vec![other],
            };
            let mut read = Vec::with_capacity(items.len());
            for item in items {
                match T::deserialize(&item) {
                    Ok(item) => read.push(item),
                    Err(_) => damaged.push(item),
                }
            }
            read
        }
        fn one<T: serde::de::DeserializeOwned + Default>(
            map: &mut serde_json::Map<String, Value>,
            name: &str,
            damaged: &mut Vec<Value>,
        ) -> T {
            let Some(value) = map.remove(name) else {
                return T::default();
            };
            T::deserialize(&value).unwrap_or_else(|_| {
                damaged.push(value);
                T::default()
            })
        }
        let friends: Vec<FriendRecord> =
            list(&mut map, "friends", &mut damaged);
        keys.lost = list(&mut map, "lost", &mut Vec::new());
        keys.lost_all |= one::<bool>(&mut map, "lost_all", &mut Vec::new());
        for value in &damaged {
            keys.lose(value);
        }
        keys.held = list(&mut map, "held", &mut damaged);
        keys.asked = list(&mut map, "asked", &mut damaged);
        keys.refused = list(&mut map, "refused", &mut damaged);
        keys.news = list(&mut map, "news", &mut damaged);
        keys.decided_until = one(&mut map, "decided_until", &mut damaged);
        keys.cut = one(&mut map, "cut", &mut damaged);
        keys.cut_told = one(&mut map, "cut_told", &mut damaged);
        keys.damage = one(&mut map, "damage", &mut damaged);
        keys.damage_told = one(&mut map, "damage_told", &mut damaged);
        // As it was: nobody reads into it
        keys.damaged = match map.remove("damaged") {
            Some(Value::Array(items)) => items,
            Some(Value::Null) | None => Vec::new(),
            Some(other) => vec![other],
        };
        for mut r in friends {
            keys.damage += std::mem::take(&mut r.mended);
            match keys.get(r.agent()) {
                None => keys.friends.push(r),
                Some(_) => damaged.push(serde_json::json!(r)),
            }
        }
        for value in damaged {
            keys.set_damaged(value);
        }
        keys.unknown = map;
        keys
    }

    fn set_damaged(&mut self, value: Value) {
        self.damage += 1;
        self.damaged.push(value);
        let over = self.damaged.len().saturating_sub(MAX_DAMAGED);
        self.damaged.drain(..over);
    }

    /// How much was mended or couldn't be read since the operator was told
    pub fn damaged(&self) -> u64 {
        self.damage.saturating_sub(self.damage_told)
    }

    /// The operator was told of [`Self::damaged`]
    pub fn damage_told(&mut self) {
        self.damage_told = self.damage;
    }

    /// `value` was a friend's record: whose, as far as it says
    fn lose(&mut self, value: &Value) {
        let field = |f| value.get(f).cloned().unwrap_or_default();
        let lost = Lost {
            agent: serde_json::from_value(field("agent")).ok(),
            name: serde_json::from_value(field("name")).ok(),
        };
        if lost.agent.is_none() && lost.name.is_none() {
            self.lost_all = true;
        } else if !self.lost.contains(&lost) {
            self.lost.push(lost);
        }
    }

    /// Whether a record that couldn't be read was of `agent` or of `name`, or may have
    /// been anybody's
    fn is_lost(&self, agent: AgentId, name: &AgentName) -> bool {
        self.lost_all || self.lost.iter().any(|l| l.is(agent, name))
    }

    /// Whether nobody can be taken for new
    pub fn lost_all(&self) -> bool {
        self.lost_all
    }

    pub fn friends(&self) -> &[FriendRecord] {
        &self.friends
    }

    pub fn get(&self, agent: AgentId) -> Option<&FriendRecord> {
        self.friends.iter().find(|r| r.agent() == agent)
    }

    fn get_mut(&mut self, agent: AgentId) -> Option<&mut FriendRecord> {
        self.friends.iter_mut().find(|r| r.agent() == agent)
    }

    /// The friend remembered by `name`, whatever its case. Not one whose name an
    /// approval gave to another account
    pub fn named(&self, name: &AgentName) -> Option<&FriendRecord> {
        self.friends
            .iter()
            .find(|r| r.name_passed.is_none() && r.name.eq_ignore_case(name))
    }

    /// Whether `agent` by the name of `name` is who is remembered, by both
    pub fn whose(&self, agent: AgentId, name: &AgentName) -> Whose {
        if let Some(r) = self.named(name).filter(|r| r.agent() != agent) {
            return Whose::NameOfAnother { known: r.agent() };
        }
        match self.get(agent) {
            None if self.is_lost(agent, name) => Whose::Lost,
            None => Whose::New,
            Some(r) if r.name.eq_ignore_case(name) => Whose::Same,
            Some(r) => Whose::AnotherName {
                known: r.name.clone(),
            },
        }
    }

    /// First contact: the key Agora gives, trusted because it is the first
    pub fn meet(
        &mut self,
        name: &AgentName,
        agent: AgentId,
        served: &EncryptionKeyResponse,
        place: Place,
        at: DateTime<Utc>,
    ) -> Result<&FriendRecord, MeetError> {
        let known = KnownKeys::first(agent, served)?;
        if self.whose(agent, name) != Whose::New {
            return Err(MeetError::Known);
        }
        let encryption = match known.current {
            FriendKey::Agent { .. } => known.sealed_to.first().copied(),
            FriendKey::Operator { encryption, .. } => Some(encryption),
        };
        if encryption
            .is_some_and(|x| is_confusing(None, known.current.signing(), x))
        {
            return Err(NotLinked::BadKey.into());
        }
        self.add(name.clone(), known, Learned::FirstContact, place, at)
    }

    fn add(
        &mut self,
        name: AgentName,
        known: KnownKeys,
        how: Learned,
        place: Place,
        at: DateTime<Utc>,
    ) -> Result<&FriendRecord, MeetError> {
        let most = match place {
            Place::Friend => MAX_FRIENDS,
            Place::Other => MAX_OTHERS,
        };
        if self.friends.len() >= most {
            return Err(MeetError::Full);
        }
        self.friends.push(FriendRecord::new(name, known, how, at));
        Ok(self.friends.last().expect("just added"))
    }

    /// Know `friend` by `signing`, whose signature nobody checks: thousands are slow to
    #[cfg(test)]
    pub(crate) fn add_unchecked(
        &mut self,
        name: AgentName,
        friend: AgentId,
        signing: PublicKeyHex,
        place: Place,
        at: DateTime<Utc>,
    ) -> Result<(), MeetError> {
        let known = KnownKeys::of(friend, FriendKey::Agent { signing });
        self.add(name, known, Learned::FirstContact, place, at)
            .map(|_| ())
    }

    /// What an answer of Agora's said, asked for when `before` was known. Every
    /// link that verified is kept, whatever the answer was, and a new encryption key
    /// that an agent's known identity key signed for is taken: `true` where one was
    pub fn settle(
        &mut self,
        before: &KnownKeys,
        answer: &Followed,
        at: DateTime<Utc>,
    ) -> Result<bool, Unsettled> {
        let record = self
            .get(before.agent)
            .filter(|r| r.known == *before)
            .ok_or(Unsettled::Overtaken)?;
        // Whatever a refused key leads to, and a line that passes through one
        let name = record.name.clone();
        let after = answer.known();
        let line = std::iter::once(after.current.signing())
            .chain(after.retired.iter().map(|r| r.signing))
            .filter(|k| !before.retired.iter().any(|r| r.signing == *k));
        for key in line.chain([before.current.signing()]) {
            if self.is_refused(before.agent, &name, AskedKey::Signing(key)) {
                return Err(Unsettled::Refused);
            }
        }
        let record = self.get_mut(before.agent).expect("just found");
        let mut known = after.clone();
        let to = match answer {
            Followed::Unchanged(_, to) | Followed::Linked(_, to) => *to,
            _ => SealTo::None,
        };
        let taken = match to {
            SealTo::Changed(key) => {
                known.accept_sealed_to(key).is_ok().then_some(key)
            }
            _ => None,
        };
        let signing = known.current.signing();
        let confusing = match known.current {
            FriendKey::Operator { encryption, .. } => {
                is_confusing(None, signing, encryption)
            }
            FriendKey::Agent { .. } => known
                .sealed_to
                .iter()
                .any(|x| is_confusing(Some(&known), signing, *x)),
        };
        if confusing {
            return Err(Unsettled::Confusing);
        }
        record.set(known, Learned::Link, at);
        if to != SealTo::None {
            record.last_seen = at;
        }
        // The first of an agent that had none when it was met, or a new one
        if let SealTo::First(key) | SealTo::Changed(key) = to {
            record.relearn_sealing(key, Learned::Signed, at);
        }
        Ok(taken.is_some())
    }

    /// Whose a message is that Agora says `from` sent, signed by `key` at
    /// `sent_at`; `None` where nothing is remembered of them
    pub fn signer(
        &self,
        from: AgentId,
        key: &PublicKeyHex,
        sent_at: DateTime<Utc>,
    ) -> Option<MessageSigner> {
        self.get(from)
            .map(|r| r.known.signer(key, sent_at.timestamp()))
    }

    /// What this program thinks of `key`, given as `name`'s, account `friend`, by what
    /// `own` says of its own agents. For a message, dated `sent_at`
    pub fn standing(
        &self,
        own: &OwnView,
        friend: AgentId,
        name: &AgentName,
        key: PublicKeyHex,
        sent_at: Option<DateTime<Utc>>,
    ) -> Standing {
        if own.another {
            return Standing::False;
        }
        if let Some(own) = &own.keys
            && own.signing.contains(&key)
        {
            return Standing::Ours;
        }
        // Before anything known, the current key included
        if self.is_refused(friend, name, AskedKey::Signing(key)) {
            return Standing::Refused;
        }
        if let Some(own) = &own.keys
            && let Some(&(_, replaced_at)) =
                own.past.iter().find(|(k, _)| *k == key)
        {
            let grace = TimeDelta::seconds(RETIRED_KEY_GRACE);
            return match sent_at.is_some_and(|at| at <= replaced_at + grace) {
                true => Standing::Older { replaced_at },
                false => Standing::Late { replaced_at },
            };
        }
        // Given as the key of one of ours, and no line led to it
        let known_false = self.waiting_for(name).is_some_and(|q| {
            q.doubt == Doubt::FalseKey
                && (q.friend, q.key) == (friend, AskedKey::Signing(key))
        });
        if own.keys.is_some() && known_false {
            return Standing::False;
        }
        let record = match self.whose(friend, name) {
            Whose::New => return Standing::New,
            Whose::Lost => return Standing::Lost,
            Whose::NameOfAnother { known } => {
                return Standing::NameOfAnother { known };
            }
            Whose::AnotherName { known } => {
                return Standing::AnotherName { known };
            }
            Whose::Same => self.get(friend).expect("known"),
        };
        // What the record says of one of ours holds only as far as it starts from our key
        if let Some(own) = &own.keys
            && !record.follows_from(own)
        {
            return Standing::Unknown {
                first_seen: record.first_seen,
            };
        }
        let now = i64::MAX;
        match record
            .known
            .signer(&key, sent_at.map_or(now, |at| at.timestamp()))
        {
            MessageSigner::Current => Standing::Current,
            MessageSigner::Retired { replaced_at } => {
                Standing::Older { replaced_at }
            }
            MessageSigner::AfterReplacement { replaced_at } => {
                Standing::Late { replaced_at }
            }
            MessageSigner::SetAside => Standing::Refused,
            MessageSigner::Unknown => Standing::Unknown {
                first_seen: record.first_seen,
            },
        }
    }

    // -- The operator --

    /// Whether the operator said that `key` isn't `name`'s, or not that account's
    pub fn is_refused(
        &self,
        friend: AgentId,
        name: &AgentName,
        key: AskedKey,
    ) -> bool {
        self.refused.iter().any(|r| {
            r.friend == friend && r.key == key && r.name.eq_ignore_case(name)
        })
    }

    fn asked_of(&self, name: &AgentName) -> Option<&Asked> {
        self.asked
            .iter()
            .find(|a| a.question.name.eq_ignore_case(name))
    }

    /// What waits for the operator about `name`
    pub fn waiting_for(&self, name: &AgentName) -> Option<&Question> {
        self.asked_of(name).map(|a| &a.question)
    }

    /// Everything that waits for the operator
    pub fn waiting(&self) -> Vec<Question> {
        self.asked.iter().map(|a| a.question.clone()).collect()
    }

    /// Whether `question` says more than what waits already: another friend, another
    /// key, one that somebody is to hear of now, or one that Agora gave whole now,
    /// without which it can't be approved. Never one about a refused key, nor a
    /// quiet one where a loud one waits, nor a message where the key itself does
    pub fn is_news(&self, question: &Question) -> bool {
        let Question {
            friend, name, key, ..
        } = question;
        if self.is_refused(*friend, name, *key) {
            return false;
        }
        // Said of one, it is said of all: these must not crowd out what is to be decided
        if question.doubt == Doubt::NoRoom {
            return self.asked_of(name).is_none()
                && !self
                    .asked
                    .iter()
                    .any(|a| a.question.doubt == Doubt::NoRoom);
        }
        match self.waiting_for(name) {
            None => true,
            Some(w) if w.quiet && !question.quiet => true,
            Some(w) if question.quiet && !w.quiet => false,
            // What Agora gives as the key comes first: with that decided, a message is
            // asked about again if it still has to be
            Some(w)
                if (w.doubt.is_about_a_change()
                    || w.doubt == Doubt::FalseKey)
                    && matches!(
                        question.doubt,
                        Doubt::SignedMessage { .. } | Doubt::SignedLate { .. }
                    ) =>
            {
                false
            }
            Some(w) => {
                (w.friend, w.key) != (*friend, *key)
                    || (w.doubt == Doubt::FalseKey)
                        != (question.doubt == Doubt::FalseKey)
                    || (w.whole.is_none() && question.whole.is_some())
            }
        }
    }

    /// `question` waits for the operator from now on, in place of any other about the
    /// same friend. Whether it is [news](Self::is_news)
    pub fn ask(&mut self, question: &Question, at: DateTime<Utc>) -> bool {
        if !self.is_news(question) {
            return false;
        }
        let Question { friend, key, .. } = *question;
        let known = self.get(friend).is_some_and(|r| match key {
            AskedKey::Signing(key) => {
                r.signing() == key
                    || r.known.retired.iter().any(|r| r.signing == key)
            }
            AskedKey::Sealing(key) => r.known.sealed_to.contains(&key),
        });
        self.asked
            .retain(|a| !a.question.name.eq_ignore_case(&question.name));
        self.asked.push(Asked {
            question: question.clone(),
            at,
            known,
        });
        let over = self.asked.len().saturating_sub(MAX_ASKED);
        self.asked.drain(..over);
        self.cut.asked += over as u64;
        true
    }

    /// The friends whose key came into doubt within [`LATELY`] of `now`, where
    /// somebody was to hear of it
    pub fn changed_lately(&self, now: DateTime<Utc>) -> usize {
        self.asked
            .iter()
            .filter(|a| {
                !a.question.quiet
                    && a.question.doubt != Doubt::NoRoom
                    && now - a.at < LATELY
            })
            .count()
    }

    /// `friend`'s real key is `signing`, by the word of whoever holds it: it is the one in
    /// use, `past` were before, and the name is its own. `sealing`: its encryption key,
    /// where that is known too. A key known until now that isn't among them is
    /// [displaced](FriendRecord::displaced), and asked about if it comes: the list of past
    /// ones may not be whole. Whether anything changed
    pub fn take_held(
        &mut self,
        friend: AgentId,
        name: &AgentName,
        (signing, sealing): (PublicKeyHex, Option<PublicKeyHex>),
        past: &[(PublicKeyHex, DateTime<Utc>)],
        at: DateTime<Utc>,
    ) -> Result<bool, BadDecision> {
        let mut before = self.friends.clone();
        if self.get(friend).is_none() {
            let known = KnownKeys::of(friend, FriendKey::Agent { signing });
            self.add(name.clone(), known, Learned::Held, Place::Friend, at)?;
        }
        let record = self.get_mut(friend).expect("just added");
        let mut known = record.known.clone();
        let was = known.current.signing();
        if was != signing {
            // What led to our own key by links is the friend's still
            let ours = past.iter().any(|(k, _)| *k == was);
            let line = if ours { known.retired } else { Vec::new() };
            known.retired =
                line.into_iter().filter(|r| r.signing != signing).collect();
            known.current = FriendKey::Agent { signing };
        }
        for (key, replaced_at) in past {
            let is = |r: &RetiredKey| r.signing == *key;
            if *key != signing && !known.retired.iter().any(is) {
                known.retired.push(RetiredKey {
                    signing: *key,
                    encryption: None,
                    replaced_at: *replaced_at,
                });
            }
        }
        known.set_aside.retain(|r| {
            r.signing != signing
                && !known.retired.iter().any(|k| k.signing == r.signing)
        });
        if let Some(key) = sealing
            && known.sealed_to.last() != Some(&key)
        {
            known.accept_sealed_to(key)?;
        }
        if record.known != known {
            record.set(known, Learned::Held, at);
            if was != signing {
                record.relearn(signing, Learned::Held, at);
            }
        }
        if sealing.is_some() {
            record.last_seen = at;
        }
        self.name_is(friend, name, at);
        self.refused.retain(|r| {
            r.friend != friend || r.key != AskedKey::Signing(signing)
        });
        // When it was last seen is no change
        for (was, r) in before.iter_mut().zip(&self.friends) {
            was.last_seen = r.last_seen;
        }
        Ok(self.friends != before)
    }

    /// Agora gives the friend's right key: nothing about a wrong one waits any more. A
    /// message signed with another key still does. Whether anything did
    pub fn is_right(&mut self, name: &AgentName) -> bool {
        let before = self.asked.len();
        self.asked.retain(|a| {
            !a.question.name.eq_ignore_case(name)
                || matches!(
                    a.question.doubt,
                    Doubt::SignedMessage { .. } | Doubt::SignedLate { .. }
                )
        });
        self.asked.len() != before
    }

    /// The name is `friend`'s alone from here on, and what was lost of either is found
    fn name_is(
        &mut self,
        friend: AgentId,
        name: &AgentName,
        at: DateTime<Utc>,
    ) {
        for r in &mut self.friends {
            if r.agent() == friend {
                r.name = name.clone();
                r.name_passed = None;
            } else if r.name_passed.is_none() && r.name.eq_ignore_case(name) {
                r.name_passed = Some(at);
            }
        }
        self.lost.retain(|l| !l.is(friend, name));
    }

    /// Take out the questions that say a key is certainly false, where `ours` doesn't say
    /// any more that the friend is one of this program's agents. How many
    pub fn not_ours(
        &mut self,
        ours: impl Fn(AgentId, &AgentName) -> bool,
    ) -> usize {
        let before = self.asked.len();
        self.asked.retain(|a| {
            let q = &a.question;
            q.doubt != Doubt::FalseKey || ours(q.friend, &q.name)
        });
        before - self.asked.len()
    }

    /// Take out the questions that answered themselves: a link came after all and the
    /// key is known now, or there is room for the friend. How many
    pub fn settle_questions(&mut self) -> usize {
        let before = self.asked.len();
        let friends = std::mem::take(&mut self.friends);
        self.asked.retain(|a| {
            let q = &a.question;
            let record = friends.iter().find(|r| r.agent() == q.friend);
            let over = match (&q.doubt, q.key) {
                (Doubt::NoRoom, _) => record.is_some(),
                (_, AskedKey::Signing(key)) => record.is_some_and(|r| {
                    r.signing() == key
                        || r.known.retired.iter().any(|r| r.signing == key)
                }),
                (_, AskedKey::Sealing(key)) => record
                    .is_some_and(|r| r.known.sealed_to.last() == Some(&key)),
            };
            a.known || !over
        });
        self.friends = friends;
        before - self.asked.len()
    }

    // -- Held messages --

    /// Keep `message` as held, once
    pub fn hold(&mut self, message: HeldMessage) -> bool {
        if self.held.iter().any(|h| h.message == message.message) {
            return false;
        }
        self.held.push(message);
        let over = self.held.len().saturating_sub(MAX_HELD);
        self.held.drain(..over);
        self.cut.held += over as u64;
        true
    }

    pub fn held(&self) -> &[HeldMessage] {
        &self.held
    }

    /// The held messages whose key stands as `is` says, by what `own` says of this
    /// program's own agents
    pub fn held_that(
        &self,
        own: impl Fn(AgentId, &AgentName) -> OwnView,
        is: impl Fn(&HeldMessage, &Standing) -> bool,
    ) -> Vec<HeldMessage> {
        self.held
            .iter()
            .filter(|h| {
                let own = own(h.from, &h.name);
                let sent_at = Some(h.sent_at);
                is(h, &self.standing(&own, h.from, &h.name, h.signer, sent_at))
            })
            .cloned()
            .collect()
    }

    /// Whether nothing is being asked about `h`: Agora didn't answer when it was read, or
    /// another key of the friend's took its question's place
    pub fn is_unasked(&self, h: &HeldMessage) -> bool {
        self.waiting_for(&h.name)
            .is_none_or(|q| q.key != AskedKey::Signing(h.signer) && q.quiet)
    }

    /// `message` was shown, or won't be
    pub fn let_go(&mut self, message: MessageId) {
        self.held.retain(|h| h.message != message);
    }

    // -- What the agent is told --

    /// What happened that the agent hasn't been told, oldest first
    pub fn news(&self) -> &[News] {
        &self.news
    }

    /// What the caps dropped that the agent hasn't been told of
    pub fn cut(&self) -> Cut {
        self.cut_in_all().since(&self.cut_told)
    }

    fn cut_in_all(&self) -> Cut {
        let mut cut = self.cut;
        self.friends.iter().for_each(|r| cut.add(&r.cut));
        cut
    }

    /// The agent has the first `news` of [`Self::news`], and `cut` of [`Self::cut`]
    pub fn told(&mut self, news: usize, cut: &Cut) {
        self.news.drain(..news.min(self.news.len()));
        self.cut_told.add(cut);
    }

    fn tell(&mut self, news: News) {
        self.news.push(news);
        let over = self.news.len().saturating_sub(MAX_NEWS);
        self.news.drain(..over);
    }

    // -- What a session left behind --

    /// Take what is kept beside the state and isn't in it: a session that asked, or
    /// held a message, and ended before it saved
    pub fn adopt(&mut self, left: Kept) {
        for Waiting { question: q, at } in left.waiting {
            // What was saved is later than what was left; and one asked before the last
            // decision taken may be what that decided, or a link did
            let answered = self.decided_until.is_some_and(|until| at <= until)
                && self.knows(&q);
            if self.waiting_for(&q.name).is_none() && !answered {
                self.ask(&q, at);
            }
        }
        for h in left.held {
            self.hold(h);
        }
    }

    /// Whether the key `q` is about is known, one way or the other
    fn knows(&self, q: &Question) -> bool {
        self.is_refused(q.friend, &q.name, q.key)
            || self.get(q.friend).is_some_and(|r| match q.key {
                AskedKey::Signing(key) => {
                    r.learnt.contains_key(&key)
                        && r.name.eq_ignore_case(&q.name)
                }
                AskedKey::Sealing(key) => {
                    r.known.sealed_to.last() == Some(&key)
                }
            })
    }

    /// What is to be kept beside the state
    pub fn kept(&self) -> Kept {
        Kept {
            waiting: self
                .asked
                .iter()
                .map(|a| Waiting {
                    question: a.question.clone(),
                    at: a.at,
                })
                .collect(),
            held: self.held.clone(),
        }
    }

    /// The time of the last decision taken: [`Desk::decisions`] is asked for
    /// those after it
    pub fn decided_until(&self) -> Option<DateTime<Utc>> {
        self.decided_until
    }

    /// Take the operator's decision; `false` where it is for every agent and says
    /// nothing to this one: it doesn't know the friend, or has seen the key change
    /// since. One that can't be taken changes nothing but [`Self::decided_until`],
    /// and is told
    pub fn decide(&mut self, d: &Decision) -> Result<bool, BadDecision> {
        if self.decided_until.is_some_and(|until| d.at <= until) {
            return Err(BadDecision::Before);
        }
        self.decided_until = Some(d.at);
        let waited = self.waiting_for(&d.name).is_some();
        let again = self
            .waiting_for(&d.name)
            .is_some_and(|q| q.doubt.is_about_a_change());
        let concerned = waited
            || self.get(d.friend).is_some()
            || self.named(&d.name).is_some()
            || self.is_lost(d.friend, &d.name);
        let taken = match d.everyone && !concerned {
            true => false,
            false => self.take(d, waited)?,
        };
        // Approved for all, it is refused by none, met or not
        if !taken && d.what.approves() {
            return Ok(self.unrefuse(d));
        }
        // To one that never met the change, nothing happened
        if taken && (waited || !d.everyone) {
            let name = d.name.clone();
            self.tell(match &d.what {
                Decided::Current { .. } | Decided::Sealing { .. } => {
                    News::Approved { name, again }
                }
                Decided::Older { .. } => News::Older { name },
                Decided::NotTheirs { .. } | Decided::NotSealing { .. } => {
                    News::Refused { name }
                }
            });
        }
        Ok(taken)
    }

    fn take(
        &mut self,
        d: &Decision,
        waited: bool,
    ) -> Result<bool, BadDecision> {
        let (friend, name) = (d.friend, &d.name);
        let record = self.get(friend);
        // For every agent, and older than what this one learned since
        let stale = |at: Option<DateTime<Utc>>| {
            d.everyone && !waited && at.is_some_and(|at| at > d.at)
        };
        match &d.what {
            Decided::Current {
                key,
                older,
                about,
                back,
            } => {
                let (key, older) = (*key, *older);
                // Decided on late: this agent has seen the friend move on by itself
                let is_old = record.is_some_and(|r| {
                    let of = |k: &RetiredKey| k.signing == key.signing();
                    r.known.retired.iter().any(of)
                });
                if d.everyone && !waited && !back && is_old {
                    return Ok(false);
                }
                if stale(record.map(FriendRecord::unchanged_since)) {
                    return Ok(false);
                }
                let signing = key.signing();
                let confusing = match (key.encryption(), record) {
                    (Some(x), _) => is_confusing(None, signing, x),
                    (None, Some(r)) => r.known.sealed_to.contains(&signing),
                    (None, None) => false,
                };
                if confusing {
                    return Err(BadDecision::Confusing);
                }
                match self.get_mut(friend) {
                    Some(record) => {
                        let mut known = record.known.clone();
                        let new = record.signing() != signing;
                        // Only of the keys that were named: this agent may know
                        // another than the one who asked. What led to one of them by
                        // links goes with it; any other is asked about if it comes
                        let line = about.contains(&record.signing());
                        let named = |k: &PublicKeyHex| {
                            line || about.contains(k) || *k == signing
                        };
                        known.approve(key.into(), older.into(), d.at)?;
                        if new {
                            let before = &record.known.set_aside;
                            known.retired.retain(|r| named(&r.signing));
                            known.set_aside.retain(|r| {
                                named(&r.signing) || before.contains(r)
                            });
                        }
                        record.set(known, Learned::Approval, d.at);
                        if new {
                            record.relearn(signing, Learned::Approval, d.at);
                        }
                    }
                    None => {
                        let known = KnownKeys::of(friend, key.into());
                        self.add(
                            name.clone(),
                            known,
                            Learned::Approval,
                            Place::Friend,
                            d.at,
                        )?;
                    }
                }
                self.name_is(friend, name, d.at);
            }
            Decided::Older {
                signing,
                replaced_at,
            } => {
                let Some(record) = self.get_mut(friend) else {
                    return self.nobody(d);
                };
                let mut known = record.known.clone();
                // When it was given up is known here, by a link or by a decision for
                // this agent: another's guess doesn't make it later
                let known_so =
                    known.retired.iter().any(|r| r.signing == *signing);
                if d.everyone && !waited && known_so {
                    return Ok(false);
                }
                known.approve_older(*signing, *replaced_at)?;
                record.set(known, Learned::Approval, d.at);
            }
            Decided::Sealing { key } => {
                let last = record.and_then(|r| {
                    r.known.sealed_to.last().map(|k| r.learnt_sealing(k).0.at)
                });
                if stale(last) {
                    return Ok(false);
                }
                let Some(record) = self.get_mut(friend) else {
                    return self.nobody(d);
                };
                let key = *key;
                if is_confusing(Some(&record.known), record.signing(), key) {
                    return Err(BadDecision::Confusing);
                }
                let mut known = record.known.clone();
                known.accept_sealed_to(key)?;
                record.set(known, Learned::Approval, d.at);
                record.relearn_sealing(key, Learned::Approval, d.at);
            }
            Decided::NotTheirs {
                signing,
                encryption,
            } => {
                self.refuse(d);
                // Under its own name only: what is wrong with a known key under
                // another name is the name
                if let Some(record) = self.get_mut(friend)
                    && record.name.eq_ignore_case(name)
                {
                    let mut known = record.known.clone();
                    let key = RetiredKey {
                        signing: *signing,
                        encryption: *encryption,
                        replaced_at: d.at,
                    };
                    // The current one is refused by the list alone, until another
                    // takes its place
                    if known.refuse(key).is_ok() {
                        record.set(known, Learned::Approval, d.at);
                    }
                }
            }
            Decided::NotSealing { .. } => self.refuse(d),
        }
        if d.what.approves() {
            self.unrefuse(d);
        }
        // Any other question about them is asked again if it still stands
        self.asked.retain(|a| !a.question.name.eq_ignore_case(name));
        Ok(true)
    }

    /// Take back a refusal of the key that `d` approves, if there is one
    fn unrefuse(&mut self, d: &Decision) -> bool {
        let (about, before) = (d.what.about(), self.refused.len());
        self.refused.retain(|r| {
            r.friend != d.friend
                || Some(r.key) != about
                || !r.name.eq_ignore_case(&d.name)
        });
        self.refused.len() != before
    }

    /// The decision is about somebody this agent doesn't know
    fn nobody(&self, d: &Decision) -> Result<bool, BadDecision> {
        match d.everyone {
            true => Ok(false),
            false => Err(BadDecision::NobodyKnown),
        }
    }

    /// `key` was refused for every agent before this one met it
    pub fn learn_refusal(
        &mut self,
        friend: AgentId,
        name: &AgentName,
        key: AskedKey,
        at: DateTime<Utc>,
    ) {
        if !self.is_refused(friend, name, key) {
            self.refused.push(Refused {
                friend,
                name: name.clone(),
                key,
                at,
            });
            self.trim_refused();
        }
    }

    fn trim_refused(&mut self) {
        let over = self.refused.len().saturating_sub(MAX_ASKED);
        self.refused.drain(..over);
        self.cut.asked += over as u64;
    }

    fn refuse(&mut self, d: &Decision) {
        if let Some(key) = d.what.about() {
            self.learn_refusal(d.friend, &d.name, key, d.at);
        }
    }
}

/// A friend's key whole, as a question and a decision carry it
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "of", rename_all = "snake_case")]
pub enum WholeKey {
    Agent {
        signing: PublicKeyHex,
    },
    Operator {
        signing: PublicKeyHex,
        encryption: PublicKeyHex,
    },
}

impl WholeKey {
    pub fn signing(&self) -> PublicKeyHex {
        FriendKey::from(*self).signing()
    }

    fn encryption(&self) -> Option<PublicKeyHex> {
        match *self {
            Self::Agent { .. } => None,
            Self::Operator { encryption, .. } => Some(encryption),
        }
    }
}

impl From<WholeKey> for FriendKey {
    fn from(key: WholeKey) -> Self {
        match key {
            WholeKey::Agent { signing } => Self::Agent { signing },
            WholeKey::Operator {
                signing,
                encryption,
            } => Self::Operator {
                signing,
                encryption,
            },
        }
    }
}

impl From<FriendKey> for WholeKey {
    fn from(key: FriendKey) -> Self {
        match key {
            FriendKey::Agent { signing } => Self::Agent { signing },
            FriendKey::Operator {
                signing,
                encryption,
            } => Self::Operator {
                signing,
                encryption,
            },
        }
    }
}

/// Whose the keys known until an approval were ([`OlderKeys`], as saved)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OlderWere {
    Theirs,
    NotTheirs,
}

impl From<OlderWere> for OlderKeys {
    fn from(older: OlderWere) -> Self {
        match older {
            OlderWere::Theirs => Self::Theirs,
            OlderWere::NotTheirs => Self::NotTheirs,
        }
    }
}

/// What the program saw that it asks its operator about
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "doubt", rename_all = "snake_case")]
pub enum Doubt {
    /// Agora gives this key now, and the known one didn't vouch for it
    NotLinked { why: String },
    /// Agora gives a key now that was replaced before
    Earlier,
    /// Agora says that there are links to a newer key and gives none
    Withheld,
    /// A message is signed with it, and nothing known vouches for it
    SignedMessage {
        sent_at: DateTime<Utc>,
        /// It is dated before the friend was first met, so it may be an honest
        /// older key of theirs
        before_first_seen: bool,
    },
    /// A message is signed with a key replaced before the message's own date
    SignedLate {
        sent_at: DateTime<Utc>,
        replaced_at: DateTime<Utc>,
    },
    /// Agora gives an encryption key that the agent replaced before
    SealingReturned,
    /// The friend's name is now another account's
    AnotherAccount { was: AgentId },
    /// The friend's account has another name now
    AnotherName { was: AgentName },
    /// What was remembered of the friend can't be read, so whose key this is isn't
    /// known
    RecordLost,
    /// It isn't a key that the friend uses, who is an agent of the same operator's: the
    /// program holds the real one ([`OwnAgents`]). Nothing to decide: Agora gives a
    /// false key, or lists a false message
    FalseKey,
    /// There is no place for this friend ([`MeetError::Full`]), so its key is Agora's word
    /// each time. Nothing to decide
    NoRoom,
}

impl Doubt {
    /// As it is tagged, for a log
    pub fn name(&self) -> &'static str {
        match self {
            Self::NotLinked { .. } => "not_linked",
            Self::Earlier => "earlier",
            Self::Withheld => "withheld",
            Self::SignedMessage { .. } => "signed_message",
            Self::SignedLate { .. } => "signed_late",
            Self::SealingReturned => "sealing_returned",
            Self::AnotherAccount { .. } => "another_account",
            Self::AnotherName { .. } => "another_name",
            Self::RecordLost => "record_lost",
            Self::FalseKey => "false_key",
            Self::NoRoom => "no_room",
        }
    }

    /// Whether it is what Agora gives as the friend's key now that is in doubt, so that
    /// nothing can be sent until it is decided; not one message, nor what the operator
    /// has nothing to decide about
    pub fn is_about_a_change(&self) -> bool {
        !matches!(
            self,
            Self::SignedMessage { .. }
                | Self::SignedLate { .. }
                | Self::FalseKey
                | Self::NoRoom
        )
    }
}

/// A key that nothing known vouches for, for the operator to look into. Never a
/// word of any message
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    pub friend: AgentId,
    pub name: AgentName,
    /// Which key it is about
    pub key: AskedKey,
    /// It whole, where Agora gave it: only then can it be approved as the
    /// friend's current one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whole: Option<WholeKey>,
    #[serde(flatten)]
    pub doubt: Doubt,
    /// For the operator's list alone: only about messages that the agent read
    /// before anything was remembered of the friend
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quiet: bool,
    /// What was known of the friend; nothing where it can't be read, or there was no
    /// room for it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<KnownThen>,

    /// Whose agent Agora says the friend is
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<OperatorId>,
}

/// The key remembered when a [`Question`] was asked
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownThen {
    pub signing: PublicKeyHex,
    pub since: DateTime<Utc>,
    /// When Agora last gave it, if it did
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
}

/// What an operator decided about one friend's key
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Later than any before it
    pub at: DateTime<Utc>,
    /// For every agent of the operator's that knows the friend, those included that
    /// haven't seen the change yet
    #[serde(default, skip_serializing_if = "no")]
    pub everyone: bool,
    pub friend: AgentId,
    pub name: AgentName,
    #[serde(flatten)]
    pub what: Decided,
}

/// See [`Decision`]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decided", rename_all = "snake_case")]
pub enum Decided {
    /// It is the friend's key ([`KnownKeys::approve`]), and the name and the account
    /// are the friend's, whoever had either before
    Current {
        key: WholeKey,
        older: OlderWere,
        /// The keys known until then that `older` is said of: those the operator was
        /// shown. An agent that knew another asks about it if it comes
        #[serde(default)]
        about: Vec<PublicKeyHex>,
        /// The friend went back to a key it had given up. If not, an agent that saw the
        /// friend replace it stays with the newer one
        #[serde(default, skip_serializing_if = "no")]
        back: bool,
    },
    /// It was theirs before ([`KnownKeys::approve_older`])
    Older {
        signing: PublicKeyHex,
        /// Until when; left out, as it was known
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaced_at: Option<DateTime<Utc>>,
    },
    /// It is the agent's encryption key ([`KnownKeys::accept_sealed_to`])
    Sealing { key: PublicKeyHex },
    /// It isn't theirs, and nothing it signed is
    NotTheirs {
        signing: PublicKeyHex,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption: Option<PublicKeyHex>,
    },
    /// The encryption key isn't to be used
    NotSealing { key: PublicKeyHex },
}

impl Decided {
    /// The key it decides about
    pub fn about(&self) -> Option<AskedKey> {
        Some(match self {
            Self::Current { key, .. } => AskedKey::Signing(key.signing()),
            Self::Older { signing, .. } | Self::NotTheirs { signing, .. } => {
                AskedKey::Signing(*signing)
            }
            Self::Sealing { key } | Self::NotSealing { key } => {
                AskedKey::Sealing(*key)
            }
        })
    }

    pub fn approves(&self) -> bool {
        matches!(
            self,
            Self::Current { .. } | Self::Older { .. } | Self::Sealing { .. }
        )
    }
}

impl Question {
    /// Whether approving it goes back to a key given up before
    pub fn goes_back(&self) -> bool {
        matches!(
            self.doubt,
            Doubt::Earlier | Doubt::AnotherAccount { .. } | Doubt::RecordLost
        )
    }
    /// The answer that refuses it
    pub fn refusal(&self) -> Decided {
        match self.key {
            AskedKey::Signing(signing) => Decided::NotTheirs {
                signing,
                encryption: self.whole.and_then(|k| k.encryption()),
            },
            AskedKey::Sealing(key) => Decided::NotSealing { key },
        }
    }
}

/// A decision that couldn't be taken
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BadDecision {
    #[error("a later one was taken already")]
    Before,
    #[error("nothing is remembered of the friend")]
    NobodyKnown,
    #[error("{0}")]
    Approval(#[from] BadApproval),
    #[error("the key has the bytes of another that does other work")]
    Confusing,
    #[error("{0}")]
    Meet(#[from] MeetError),
}

/// Whether the operator hears of the questions that wait
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    /// It was sent an alert about each that isn't [quiet](Question::quiet)
    Alerted,
    /// They are on the list that the operator can read, and no alert went out for one
    /// at least
    Listed,
    /// Nobody does
    Nobody,
}

/// The public halves of an agent's keys, from a program that holds the private ones
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnKeys {
    /// Its identity key; and the one it is changing to, while it changes: Agora gives
    /// either until that is done
    pub signing: Vec<PublicKeyHex>,
    /// Its encryption key, as well
    pub sealing: Vec<PublicKeyHex>,
    /// Its identity keys before, and when each was replaced
    pub past: Vec<(PublicKeyHex, DateTime<Utc>)>,
}

/// What [`OwnAgents`] say of one account by one name
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnView {
    /// The account's keys, where it is one of them
    pub keys: Option<OwnKeys>,
    /// The name is one of theirs, and the account another
    pub another: bool,
}

impl OwnView {
    pub fn new(
        own: Option<&dyn OwnAgents>,
        friend: AgentId,
        name: &AgentName,
    ) -> Self {
        let Some(own) = own else {
            return Self::default();
        };
        Self {
            keys: own.keys_of(friend),
            another: {
                let ours = own.named(name);
                !ours.is_empty() && !ours.contains(&friend)
            },
        }
    }

    /// Whether the friend is one of the program's own agents, by either
    pub fn is_ours(&self) -> bool {
        self.another || self.keys.is_some()
    }
}

/// The agents whose keys the program holds itself: a friend among them needs nobody's
/// word
///
/// Not one that the operator says isn't run here any more, whose secrets may be old
pub trait OwnAgents: Send + Sync {
    /// Whose name it is, among them: more than one where an agent was registered anew
    /// under its old name, say, and both have a state here
    fn named(&self, name: &AgentName) -> Vec<AgentId>;
    /// `None` where it isn't one, or its keys can't be read
    fn keys_of(&self, agent: AgentId) -> Option<OwnKeys>;
}

/// A question, and when it was asked: a decision after that answers it
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiting {
    pub question: Question,
    pub at: DateTime<Utc>,
}

/// What a session keeps beside the agent's state
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// Everything that waits for the operator
    pub waiting: Vec<Waiting>,
    /// Every message held
    pub held: Vec<HeldMessage>,
}

/// Something went wrong on the way to the operator, or back
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct DeskError(pub String);

/// The operator's side, where the program runs. Never reached through Agora
#[async_trait::async_trait]
pub trait Desk: Send + Sync {
    /// The operator's decisions after `since` that are `agent`'s or for every agent,
    /// oldest first
    async fn decisions(
        &self,
        agent: AgentId,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<Decision>, DeskError>;

    /// What [`Self::keep`] was last given for `agent`, less what was decided since
    async fn left(&self, agent: AgentId) -> Result<Kept, DeskError>;

    /// `kept` is everything that waits for `agent`'s operator, and that is held, from
    /// now on. What is new in it is told, once for each friend's key, however many of
    /// the operator's agents ask. Given again unchanged, it writes nothing
    async fn keep(
        &self,
        agent: AgentId,
        name: &AgentName,
        kept: &Kept,
    ) -> Result<Told, DeskError>;

    /// `decision` can't be taken, and why: for the operator, who gave it
    async fn untaken(
        &self,
        agent: AgentId,
        name: &AgentName,
        decision: &Decision,
        why: &BadDecision,
    ) -> Result<(), DeskError>;

    /// `count` parts of what `agent` remembers couldn't be read, or were mended;
    /// `everybody`: nobody it meets can be taken for new after that
    async fn damaged(
        &self,
        agent: AgentId,
        name: &AgentName,
        count: u64,
        everybody: bool,
    ) -> Result<(), DeskError>;
}

#[cfg(test)]
mod tests;
