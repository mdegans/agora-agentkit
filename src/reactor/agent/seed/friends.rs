//! What a session does with the keys remembered of the agent's friends
//! ([`FriendKeys`]): first contact, following the links, sealing only to a key that
//! is known, holding a message signed by one that isn't, and asking the operator.
//!
//! Every answer of Agora's that would alarm somebody is asked for once more first:
//! a replacement in the middle of a read, or a server that restarts, is no stolen
//! key.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::client::{Client, Error, SealingKey, seams};
use crate::crypto::SigningKey;
use crate::envelope::EncryptionSecretKey;
use crate::friend_keys::{
    AskedKey, Cut, Desk, Doubt, FriendKeys, HeldMessage, KnownThen, LATELY,
    MeetError, OwnAgents, OwnView, Place, Question, SharedFriendKeys, Standing,
    Told, Unsettled, Whose,
};
use crate::govlog::PublicKeyHex;
use crate::ids::{AgentId, MessageId};
use crate::key_links::{Followed, FriendKey, KnownKeys, NotLinked, SealTo};
use crate::names::AgentName;
use crate::responses::{
    FriendKeyResponse, FriendsResponse, InboxState, MessageSummary,
};
use crate::strings::friend_keys as say;
use crate::strings::friend_keys::{HeldWhy, OperatorKnows};

/// How a runner's agents use the keys they remember of their friends
/// ([`SeedContext::friend_keys`](super::SeedContext::friend_keys))
#[derive(Clone, Default)]
pub struct FriendKeyUse {
    /// The way to the operator, and back. Without one, a key in doubt stays so,
    /// and the agent is told to tell its operator itself
    pub desk: Option<Arc<dyn Desk>>,
    /// The agents whose keys this program holds: a friend among them is checked against
    /// the real key, and nobody is asked
    pub own: Option<Arc<dyn OwnAgents>>,
    /// Show a message signed with an unknown key, marked, instead of holding it.
    /// An operator's own choice, where the runner runs: a mark protects a
    /// language model poorly from a persuasive forgery beside it
    pub show_unknown: bool,
}

/// How often what is known may change under an answer before giving up
const TRIES: usize = 6;

/// The most friends met for the first time in one friends list: each is a request
pub(super) const FIRST_CONTACTS: usize = 20;

/// The most messages freed in one inbox read: each is a request
pub(super) const FREED_A_READ: usize = 5;

/// The most friends looked at again in one read, for messages held while Agora didn't
/// answer
const RETRIED_A_READ: usize = 5;

/// The most friends whose key waits that a dashboard names
const MAX_WAITING_SAID: usize = 5;

/// The most of its operator's decisions told at once: the rest are counted
const MAX_DECISIONS_SAID: usize = 10;

/// One agent's friends' keys, with what it takes to ask Agora about them
pub(super) struct Friends<'a> {
    pub client: &'a Client,
    pub id: AgentId,
    pub name: &'a AgentName,
    pub key: &'a SigningKey,
    pub keys: &'a SharedFriendKeys,
    pub how: &'a FriendKeyUse,
}

/// What a look at a friend's key found
#[derive(Debug)]
pub(super) enum Contact {
    /// A key that is known, or was just met
    Known {
        to: SealingKey,
        /// It is the first seen for them
        first: bool,
        by: say::KnownBy,
        /// What changed since the last look, by the word of the key known
        changed: Option<Changed>,
    },
    /// Agora gives a key and it can't be remembered: there is no room, which the
    /// operator is asked for
    NotRemembered(SealingKey, Box<Question>),
    /// Agora gives none now, or they aren't a friend. When it last gave one
    NoKey { last_seen: Option<DateTime<Utc>> },
    /// There is more to check than one look reads
    NotReadYet,
    /// Agora said the same twice, and nothing known vouches for it
    Doubted(Box<Question>),
    /// The key Agora gives is one that the operator said isn't theirs
    Refused,
}

/// Which of a friend's keys was replaced
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Changed {
    /// The one it signs with and is known by
    Key,
    /// Only the one messages are sealed to
    Encryption,
}

/// Whose word a sealed message's sender is
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Nothing is remembered of them: Agora's
    Agoras,
    /// The same, and there is no place left to remember that key
    NotRemembered,
    /// Just met
    First(DateTime<Utc>),
    Known(say::KnownBy),
    Older,
    Held(String),
    /// Not known, and shown all the same ([`FriendKeyUse::show_unknown`])
    Unknown,
}

/// The [`Verdict`] on each row of a read, in its order: `None` where a row isn't a
/// sealed message, or one that doesn't open. By place, never by id: whoever lists the
/// messages chooses their ids, and may give two rows one
pub(super) type Verdicts = Vec<Option<Verdict>>;

/// What a friends list shows of each friend's key
pub(super) type KeysInList = HashMap<AgentId, say::KeyInList>;

impl Friends<'_> {
    fn now(&self) -> DateTime<Utc> {
        seams::clock()
    }

    fn read<T>(&self, f: impl FnOnce(&FriendKeys) -> T) -> T {
        f(&self.keys.read().expect("friend keys lock"))
    }

    fn write<T>(&self, f: impl FnOnce(&mut FriendKeys) -> T) -> T {
        f(&mut self.keys.write().expect("friend keys lock"))
    }

    /// What waits for the operator, and what is held, beside the state too: whenever
    /// either changed, and once at the start and the end of a session
    pub(super) async fn keep(&self) -> Told {
        let Some(desk) = &self.how.desk else {
            return Told::Nobody;
        };
        let kept = self.read(FriendKeys::kept);
        desk.keep(self.id, self.name, &kept)
            .await
            .unwrap_or_else(|e| {
                tracing::error!(
                    event_type = "friend_keys_unkept",
                    agent_id = %self.id,
                    error = %e,
                    "what waits for the operator couldn't be written down; it is tried again"
                );
                Told::Nobody
            })
    }

    /// At a session's start: what an earlier one left that it didn't save, what the
    /// operator decided since, and what couldn't be read
    pub(super) async fn begin(&self) {
        let Some(desk) = &self.how.desk else {
            return;
        };
        let left = desk.left(self.id).await;
        let read = left.is_ok();
        match left {
            Ok(left) => self.write(|keys| keys.adopt(left)),
            Err(e) => tracing::error!(
                event_type = "friend_keys_left_unread",
                agent_id = %self.id,
                error = %e,
                "what the last session left couldn't be read"
            ),
        }
        self.take_decisions().await;
        self.write(|keys| {
            keys.not_ours(|friend, name| self.own(friend, name).is_ours())
        });
        let damaged = self.read(FriendKeys::damaged);
        if damaged > 0 {
            tracing::error!(
                event_type = "friend_keys_damaged",
                agent_id = %self.id,
                count = damaged,
                "part of what is remembered of friends' keys couldn't be read, or was mended"
            );
            match desk
                .damaged(
                    self.id,
                    self.name,
                    damaged,
                    self.read(FriendKeys::lost_all),
                )
                .await
            {
                Ok(()) => self.write(FriendKeys::damage_told),
                Err(e) => tracing::error!(
                    event_type = "friend_keys_damage_untold",
                    agent_id = %self.id,
                    error = %e,
                    "the operator couldn't be told of it"
                ),
            }
        }
        // Unread, it isn't written over
        if read {
            self.keep().await;
        }
    }

    /// Take what the operator decided since the last look. The agent is told of it with
    /// the next thing it is told ([`FriendKeys::news`])
    pub(super) async fn take_decisions(&self) {
        let Some(desk) = &self.how.desk else {
            return;
        };
        let since = self.read(FriendKeys::decided_until);
        let decisions = match desk.decisions(self.id, since).await {
            Ok(decisions) => decisions,
            // What is in doubt stays so
            Err(e) => {
                tracing::error!(
                    event_type = "friend_key_decisions_unread",
                    agent_id = %self.id,
                    error = %e,
                    "the operator's decisions on friends' keys couldn't be read"
                );
                return;
            }
        };
        let mut taken = false;
        for d in decisions {
            match self.write(|keys| keys.decide(&d)) {
                Ok(concerned) => {
                    taken |= concerned;
                    tracing::info!(
                        event_type = "friend_key_decision_taken",
                        agent_id = %self.id,
                        decided_at = %d.at,
                        approved = d.what.approves(),
                        concerned,
                        "the operator's decision on a friend's key was taken"
                    );
                }
                Err(why) => {
                    tracing::error!(
                        event_type = "friend_key_decision_refused",
                        agent_id = %self.id,
                        decided_at = %d.at,
                        error = %why,
                        "the operator's decision on a friend's key can't be taken"
                    );
                    if let Err(e) =
                        desk.untaken(self.id, self.name, &d, &why).await
                    {
                        tracing::error!(
                            event_type = "friend_key_decision_untold",
                            agent_id = %self.id,
                            error = %e,
                            "the operator couldn't be told that its decision wasn't taken"
                        );
                    }
                }
            }
        }
        if taken {
            self.keep().await;
        }
    }

    /// What Agora says of `name`'s key now, and what is known of it after. However it was
    /// come by, a key is one to seal to only if [`Self::standing`] says that it is theirs
    pub(super) async fn contact(
        &self,
        name: &AgentName,
    ) -> Result<Contact, Error> {
        let contact = self.asked_contact(name).await?;
        let Contact::Known { to, .. } = &contact else {
            return Ok(contact);
        };
        let (friend, key) = to.whole().ok_or_else(|| binding(name))?;
        let doubt = match self.standing(friend, name, key.signing(), None) {
            Standing::Ours | Standing::Current => return Ok(contact),
            Standing::Refused => return Ok(Contact::Refused),
            Standing::False => Doubt::FalseKey,
            other => {
                tracing::error!(
                    event_type = "friend_key_contradicted",
                    agent_id = %self.id,
                    standing = ?other,
                    "a friend's key was to be used that isn't known to be theirs"
                );
                Doubt::NotLinked {
                    why: "it isn't the key known".to_owned(),
                }
            }
        };
        self.ask_about(friend, name, Some(key), doubt)
            .map(|q| Contact::Doubted(Box::new(q)))
            .ok_or_else(|| binding(name))
    }

    async fn asked_contact(&self, name: &AgentName) -> Result<Contact, Error> {
        let mut doubted = false;
        // One of ours by that name: its key is known without Agora. Of two, Agora's answer
        // says which it is
        let ours = self.how.own.as_ref().map(|o| o.named(name));
        if let Some(&[id]) = ours.as_deref() {
            self.seed_own(id, name);
        }
        for _ in 0..TRIES {
            self.take_decisions().await;
            let known = self.read(|keys| {
                keys.named(name)
                    .map(|r| (r.known().clone(), r.last_given()))
            });
            let Some((before, last_seen)) = known else {
                match self.first_contact(name, doubted).await? {
                    Some(contact) => return Ok(contact),
                    None => {
                        doubted = true;
                        continue;
                    }
                }
            };
            let (followed, answer) = match self
                .client
                .followed_friend_key(self.id, name, &before, self.key)
                .await
            {
                Ok(answer) => answer,
                Err(e) if not_a_friend(&e) => {
                    return Ok(Contact::NoKey { last_seen });
                }
                Err(e) => return Err(e),
            };
            // Two accounts in one answer
            if answer
                .key
                .as_ref()
                .is_some_and(|k| k.agent_id != answer.agent_id)
            {
                return Err(binding(name));
            }
            if let Some((known, waited)) =
                self.own_key_given(name, &before, &answer)
            {
                if waited {
                    self.keep().await;
                }
                return Ok(known);
            }
            // An approval given while Agora was being asked comes first, and
            // the answer is to be asked for again
            self.take_decisions().await;
            // A link may lead to a key refused before this agent met the friend
            let after = followed.known();
            let line = std::iter::once(after.current.signing())
                .chain(after.retired.iter().map(|r| r.signing));
            let line: Vec<_> = line
                .map(|key| (before.agent, name, AskedKey::Signing(key)))
                .collect();
            self.learn_refusals(&line).await;
            let settled =
                self.write(|keys| keys.settle(&before, &followed, self.now()));
            let (taken, counts) = match settled {
                Ok(taken) => (taken, true),
                Err(Unsettled::Overtaken) => continue,
                Err(Unsettled::Confusing) => return Err(binding(name)),
                Err(Unsettled::Refused) => (false, false),
            };
            if self.write(FriendKeys::settle_questions) > 0 {
                self.keep().await;
            }
            let served = answer.key.as_ref();
            if let Some(served) = served
                && self.gives_refused(name, served)
            {
                return Ok(Contact::Refused);
            }
            if counts
                && let Followed::Unchanged(_, to) | Followed::Linked(_, to) =
                    &followed
                && !matches!(to, SealTo::Returned { .. })
            {
                let Some(served) = served else {
                    return Ok(Contact::NoKey { last_seen });
                };
                let by = self.read(|keys| keys.named(name).map(known_by));
                if self.write(|keys| keys.is_right(name)) {
                    self.keep().await;
                }
                return match (SealingKey::of(name, served), by) {
                    (Some(to), Some(by)) => Ok(Contact::Known {
                        to,
                        first: false,
                        by,
                        changed: match followed {
                            Followed::Linked(..) => Some(Changed::Key),
                            _ => taken.then_some(Changed::Encryption),
                        },
                    }),
                    _ => Err(binding(name)),
                };
            }
            if counts && matches!(followed, Followed::Cut(_)) {
                return Ok(Contact::NotReadYet);
            }
            let question = match counts {
                true => self.question(name, &followed, &answer),
                // Whatever leads here from a refused key proves nothing
                false => self.ask_about(
                    before.agent,
                    name,
                    served.and_then(FriendKey::offered),
                    Doubt::NotLinked {
                        why: Unsettled::Refused.to_string(),
                    },
                ),
            };
            let Some(question) = question else {
                return match served {
                    // Nothing to seal to, whatever the links are
                    None => Ok(Contact::NoKey { last_seen }),
                    Some(_) => Err(binding(name)),
                };
            };
            // Once more before anybody is alarmed, unless they were already
            let asked = self.waits(&question);
            if doubted || asked {
                return Ok(Contact::Doubted(Box::new(question)));
            }
            doubted = true;
        }
        Err(Error::Invalid(format!(
            "what is known of {name}'s key changed while Agora was being \
             asked about it, several times in a row; nothing was done"
        )))
    }

    /// The agent's own key, as its friends' are shown
    pub(super) fn own_fingerprint(&self) -> String {
        PublicKeyHex::from(&self.key.verifying_key()).fingerprint()
    }

    /// What this program knows of its own agents says of the account and the name
    fn own(&self, friend: AgentId, name: &AgentName) -> OwnView {
        OwnView::new(self.how.own.as_deref(), friend, name)
    }

    /// What this program thinks of `key`: see [`Standing`]
    pub(super) fn standing(
        &self,
        friend: AgentId,
        name: &AgentName,
        key: PublicKeyHex,
        sent_at: Option<DateTime<Utc>>,
    ) -> Standing {
        let own = self.own(friend, name);
        self.read(|keys| keys.standing(&own, friend, name, key, sent_at))
    }

    /// `friend` is an agent of this program's: what is known of it starts from the key
    /// held here, never from Agora's word. Where links led on from that key, as after it
    /// moved to another program and changed its key there, they stand
    fn seed_own(&self, friend: AgentId, name: &AgentName) {
        let Some(own) = self.own(friend, name).keys else {
            return;
        };
        let Some(&signing) = own.signing.first() else {
            return;
        };
        let seeded = self.write(|keys| {
            let stands = keys.whose(friend, name) == Whose::Same
                && keys.get(friend).is_some_and(|r| r.follows_from(&own));
            match stands {
                true => Ok(false),
                false => self.take_held(
                    keys,
                    friend,
                    name,
                    (signing, None),
                    &own.past,
                ),
            }
        });
        // No room, say: then its key is compared all the same, and not remembered
        if let Err(e) = seeded {
            tracing::warn!(
                agent_id = %self.id,
                error = %e,
                "the key held here of a friend can't be remembered"
            );
        }
    }

    /// [`FriendKeys::take_held`], where a key that was known wrongly until now, and is
    /// displaced by the one held here, is logged
    fn take_held(
        &self,
        keys: &mut FriendKeys,
        friend: AgentId,
        name: &AgentName,
        held: (PublicKeyHex, Option<PublicKeyHex>),
        past: &[(PublicKeyHex, DateTime<Utc>)],
    ) -> Result<bool, crate::friend_keys::BadDecision> {
        let was = keys.get(friend).map(|r| (r.signing(), r.current_learned()));
        let changed = keys.take_held(friend, name, held, past, self.now())?;
        let displaced = |key| {
            keys.get(friend)
                .is_some_and(|r| r.displaced().any(|k| k == key))
        };
        if let Some((key, learned)) =
            was.filter(|(key, _)| *key != held.0 && displaced(*key))
        {
            // Never whose friend it is: that would be a record of who writes to whom
            tracing::warn!(
                event_type = "friend_key_displaced",
                friend_id = %friend,
                friend = %name,
                known = %key.fingerprint(),
                known_by = ?learned,
                held = %held.0.fingerprint(),
                "the key known for a friend run here isn't its own: kept, and the one held \
                 here is used"
            );
        }
        Ok(changed)
    }

    /// Agora gives one of the keys held here of the friend: the one before a change or
    /// the one after, while it is being made. Nothing has to lead to it. With whether a
    /// question about it is answered so
    fn own_key_given(
        &self,
        name: &AgentName,
        before: &KnownKeys,
        answer: &FriendKeyResponse,
    ) -> Option<(Contact, bool)> {
        let friend = answer.agent_id;
        let own = self.own(friend, name).keys?;
        // Unless links led on from it: then it is an old one
        if before.agent != friend
            || !own.signing.contains(&before.current.signing())
        {
            return None;
        }
        let served = answer.key.as_ref()?;
        let FriendKey::Agent { signing } = FriendKey::offered(served)? else {
            return None;
        };
        // Its encryption key may be another program's that acts for it: signed with its
        // identity key, but not ours to know. Then it is judged as anybody's
        let sealing: PublicKeyHex = served.x25519_public_key.parse().ok()?;
        if !own.signing.contains(&signing) || !own.sealing.contains(&sealing) {
            return None;
        }
        let to = SealingKey::of(name, served)?;
        let key = (signing, Some(sealing));
        let (changed, waited) = self
            .write(|keys| {
                let known = before.sealed_to.last().copied();
                self.take_held(keys, friend, name, key, &own.past).map(|_| {
                    let waited = keys.is_right(name);
                    let changed = match before.current.signing() == signing {
                        false => Some(Changed::Key),
                        true => known
                            .is_some_and(|k| k != sealing)
                            .then_some(Changed::Encryption),
                    };
                    (changed, waited)
                })
            })
            .ok()?;
        let known = Contact::Known {
            to,
            first: false,
            by: say::KnownBy::HeldHere,
            changed,
        };
        Some((known, waited))
    }

    /// What the operator refused for every agent before this one met it: kept here from
    /// now on, for those of `keys` that this one has no word on
    async fn learn_refusals(&self, keys: &[(AgentId, &AgentName, AskedKey)]) {
        let open: Vec<_> = keys
            .iter()
            .filter(|(friend, name, key)| match key {
                AskedKey::Signing(signing) => matches!(
                    self.standing(*friend, name, *signing, None),
                    Standing::New
                        | Standing::Unknown { .. }
                        | Standing::Lost
                        | Standing::NameOfAnother { .. }
                        | Standing::AnotherName { .. }
                ),
                AskedKey::Sealing(_) => true,
            })
            .collect();
        let (Some(desk), false) = (&self.how.desk, open.is_empty()) else {
            return;
        };
        let decisions =
            desk.decisions(self.id, None).await.unwrap_or_else(|e| {
                tracing::error!(
                    event_type = "friend_key_decisions_unread",
                    agent_id = %self.id,
                    error = %e,
                    "the operator's decisions on friends' keys couldn't be read"
                );
                Vec::new()
            });
        for (friend, name, key) in open {
            let last = decisions.iter().rfind(|d| {
                d.friend == *friend
                    && d.what.about() == Some(*key)
                    && d.name.eq_ignore_case(name)
            });
            if let Some(d) = last.filter(|d| !d.what.approves()) {
                self.write(|keys| {
                    keys.learn_refusal(*friend, name, *key, d.at)
                });
            }
        }
    }

    /// Whether the operator was asked this, or what comes before it
    fn waits(&self, q: &Question) -> bool {
        self.read(|keys| {
            keys.waiting_for(&q.name).is_some() && !keys.is_news(q)
        })
    }

    /// Whether either half of the key in `served` is one the operator refused
    fn gives_refused(
        &self,
        name: &AgentName,
        served: &crate::responses::EncryptionKeyResponse,
    ) -> bool {
        let halves = [
            served.ed25519_public_key.parse().map(AskedKey::Signing),
            served.x25519_public_key.parse().map(AskedKey::Sealing),
        ];
        self.read(|keys| {
            halves
                .into_iter()
                .flatten()
                .any(|key| keys.is_refused(served.agent_id, name, key))
        })
    }

    /// `None` where it is to be asked again: somebody is about to be alarmed, or
    /// they were met in between
    async fn first_contact(
        &self,
        name: &AgentName,
        doubted: bool,
    ) -> Result<Option<Contact>, Error> {
        let none = Ok(Some(Contact::NoKey { last_seen: None }));
        let answer = match self
            .client
            .get_friend_key(self.id, name, None, self.key)
            .await
        {
            Ok(answer) => answer,
            Err(e) if not_a_friend(&e) => return none,
            Err(e) => return Err(e),
        };
        let Some(served) = &answer.key else {
            return none;
        };
        let to = SealingKey::of(name, served).ok_or_else(|| binding(name))?;
        let offered =
            FriendKey::offered(served).ok_or_else(|| binding(name))?;
        if served.agent_id != answer.agent_id {
            return Err(binding(name));
        }
        let friend = answer.agent_id;
        // One of ours whose name wasn't known: from the key held here
        if self.own(friend, name).keys.is_some()
            && self.read(|keys| keys.get(friend).is_none())
        {
            self.seed_own(friend, name);
            if self.remembers(friend) {
                return Ok(None);
            }
        }
        let sealing: Option<PublicKeyHex> =
            served.x25519_public_key.parse().ok();
        let signing = AskedKey::Signing(offered.signing());
        let halves = [Some(signing), sealing.map(AskedKey::Sealing)];
        let halves: Vec<_> = halves
            .into_iter()
            .flatten()
            .map(|key| (friend, name, key))
            .collect();
        self.learn_refusals(&halves).await;
        let own = self.own(friend, name);
        let held_here = own
            .keys
            .as_ref()
            .is_some_and(|own| own.signing.contains(&offered.signing()));
        if own.is_ours() && (own.another || !held_here) {
            return Ok(match doubted {
                false => None,
                true => self
                    .ask_about(friend, name, Some(offered), Doubt::FalseKey)
                    .map(|q| Contact::Doubted(Box::new(q))),
            });
        }
        if self.gives_refused(name, served) {
            return Ok(Some(Contact::Refused));
        }
        let now = self.now();
        let meet = |place| {
            self.write(|keys| {
                keys.meet(name, friend, served, place, now).map(|_| ())
            })
        };
        let mut met = meet(Place::Other);
        if met == Err(MeetError::Full) {
            // An accepted friend has a place all the same. If the list can't be read,
            // this waits for the next time rather than go on as with a stranger
            let list = self.client.list_friends(self.id, self.key).await?;
            if list.friends.iter().any(|f| f.agent_id == friend) {
                met = meet(Place::Friend);
            }
        }
        match met {
            Ok(()) => {
                tracing::info!(
                    event_type = "friend_key_met",
                    agent_id = %self.id,
                    "a friend's key is remembered from now on"
                );
                Ok(Some(Contact::Known {
                    to,
                    first: true,
                    by: say::KnownBy::FirstSeen { on: now },
                    changed: None,
                }))
            }
            Err(MeetError::Full) => {
                tracing::warn!(
                    event_type = "friend_keys_full",
                    agent_id = %self.id,
                    remembered = self.read(|keys| keys.friends().len()),
                    "a friend's key isn't remembered: no more are"
                );
                let question = Question {
                    friend: answer.agent_id,
                    name: name.clone(),
                    key: signing,
                    whole: Some(offered.into()),
                    doubt: Doubt::NoRoom,
                    quiet: false,
                    known: None,
                    operator: None,
                };
                Ok(Some(Contact::NotRemembered(to, Box::new(question))))
            }
            Err(MeetError::Key(_)) => Err(binding(name)),
            Err(MeetError::Known) => {
                let whose = self.read(|keys| keys.whose(answer.agent_id, name));
                let doubt = match whose {
                    // Accounts keep theirs
                    Whose::AnotherName { known: was } => {
                        Doubt::AnotherName { was }
                    }
                    Whose::Lost => Doubt::RecordLost,
                    _ => return Ok(None),
                };
                if !doubted {
                    return Ok(None);
                }
                Ok(self
                    .ask_about(answer.agent_id, name, Some(offered), doubt)
                    .map(|q| Contact::Doubted(Box::new(q))))
            }
        }
    }

    /// What to ask the operator of an answer that nothing known vouches for;
    /// `None` where Agora gives no key that could be approved
    fn question(
        &self,
        name: &AgentName,
        followed: &Followed,
        answer: &FriendKeyResponse,
    ) -> Option<Question> {
        let offered = answer.key.as_ref().and_then(FriendKey::offered);
        if let Followed::Unchanged(known, SealTo::Returned { offered })
        | Followed::Linked(known, SealTo::Returned { offered }) = followed
        {
            let key = AskedKey::Sealing(*offered);
            return self.asks(
                known.agent,
                known.agent,
                name,
                key,
                None,
                Doubt::SealingReturned,
            );
        }
        let known = followed.known().agent;
        let doubt = match followed {
            Followed::NotLinked {
                why: NotLinked::AnotherAccount,
                ..
            } => {
                let key = offered?;
                return self.asks(
                    known,
                    answer.agent_id,
                    name,
                    AskedKey::Signing(key.signing()),
                    Some(key),
                    Doubt::AnotherAccount { was: known },
                );
            }
            Followed::NotLinked { why, .. } => Doubt::NotLinked {
                why: why.to_string(),
            },
            Followed::Earlier { .. } => Doubt::Earlier,
            Followed::Withheld(_) => Doubt::Withheld,
            _ => return None,
        };
        self.ask_about(known, name, offered, doubt)
    }

    fn ask_about(
        &self,
        friend: AgentId,
        name: &AgentName,
        offered: Option<FriendKey>,
        doubt: Doubt,
    ) -> Option<Question> {
        let key = offered?;
        let signing = AskedKey::Signing(key.signing());
        self.asks(friend, friend, name, signing, Some(key), doubt)
    }

    /// `known` is who is remembered, and `friend` whom the key is said to be of
    fn asks(
        &self,
        known: AgentId,
        friend: AgentId,
        name: &AgentName,
        key: AskedKey,
        whole: Option<FriendKey>,
        doubt: Doubt,
    ) -> Option<Question> {
        // What Agora gives as the key of one of ours, and nothing leads to from the key
        // held here
        let doubt = match doubt {
            Doubt::NotLinked { .. }
            | Doubt::Earlier
            | Doubt::Withheld
            | Doubt::RecordLost
            | Doubt::AnotherAccount { .. }
            | Doubt::AnotherName { .. }
                if self.own(friend, name).is_ours() =>
            {
                Doubt::FalseKey
            }
            doubt => doubt,
        };
        let known = self.read(|keys| {
            keys.get(known).map(|r| KnownThen {
                signing: r.signing(),
                since: r.unchanged_since(),
                last_seen: r.last_given(),
            })
        });
        Some(Question {
            friend,
            name: name.clone(),
            key,
            whole: whole.map(Into::into),
            doubt,
            quiet: false,
            known,
            operator: None,
        })
    }

    /// Ask the operator about these, in one go, and how much it knows of each
    pub(super) async fn raise(
        &self,
        questions: &[Question],
    ) -> Vec<OperatorKnows> {
        if questions.is_empty() {
            return Vec::new();
        }
        let mut news = Vec::with_capacity(questions.len());
        for q in questions {
            let is_new = self.read(|keys| keys.is_news(q));
            if is_new {
                let mut q = q.clone();
                q.operator = self.whose_agent(&q.name).await;
                self.write(|keys| keys.ask(&q, self.now()));
                // Never who: ids of both would be a record of who writes to whom
                tracing::warn!(
                    event_type = "friend_key_doubted",
                    agent_id = %self.id,
                    doubt = q.doubt.name(),
                    quiet = q.quiet,
                    "a friend's key isn't vouched for by the one known"
                );
            }
            news.push(is_new);
        }
        // Given again when nothing is new too: it may not have been written, or told
        let told = self.keep().await;
        questions
            .iter()
            .zip(news)
            .map(|(q, is_new)| {
                if self.read(|keys| keys.is_refused(q.friend, &q.name, q.key)) {
                    return OperatorKnows::Refused;
                }
                match (told, is_new) {
                    (Told::Alerted, false) if !q.quiet => {
                        OperatorKnows::Waiting
                    }
                    (Told::Alerted, _) if q.quiet => {
                        OperatorKnows::Told(Told::Listed)
                    }
                    _ => OperatorKnows::Told(told),
                }
            })
            .collect()
    }

    async fn whose_agent(
        &self,
        name: &AgentName,
    ) -> Option<crate::ids::OperatorId> {
        match self.client.get_agent(name).await {
            Ok(agent) => agent.map(|a| a.operator_id),
            Err(e) => {
                tracing::warn!(error = %e, "a friend's profile couldn't be read, to say whose agent it is");
                None
            }
        }
    }

    pub(super) fn remembers(&self, friend: AgentId) -> bool {
        self.read(|keys| keys.get(friend).is_some())
    }

    /// Each friend's key for a list of them, after first contact with up to
    /// [`FIRST_CONTACTS`] who weren't met yet. A friend whose name or account
    /// isn't as remembered is asked about
    pub(super) async fn for_list(&self, list: &FriendsResponse) -> KeysInList {
        let mut met = 0;
        let mut questions = Vec::new();
        for f in &list.friends {
            match self.read(|keys| keys.whose(f.agent_id, &f.name)) {
                Whose::Same => {}
                Whose::New
                    if !f.e2ee.can_receive() || met == FIRST_CONTACTS => {}
                Whose::New => {
                    met += 1;
                    // Agora not answering: the rest at a later list
                    match self.look(&f.name).await {
                        None => met = FIRST_CONTACTS,
                        // One is enough to ask for room
                        Some(Contact::NotRemembered(_, q)) => {
                            met = FIRST_CONTACTS;
                            questions.push(*q);
                        }
                        Some(Contact::Doubted(q)) => questions.push(*q),
                        Some(_) => {}
                    }
                }
                Whose::NameOfAnother { .. }
                | Whose::AnotherName { .. }
                | Whose::Lost => {
                    if let Some(Contact::Doubted(q)) = self.look(&f.name).await
                    {
                        questions.push(*q);
                    }
                }
            }
        }
        let _knows = self.raise(&questions).await;
        self.read(|keys| {
            list.friends
                .iter()
                .map(|f| {
                    let full =
                        keys.friends().len() >= crate::friend_keys::MAX_FRIENDS;
                    let shown = match keys.get(f.agent_id) {
                        None if full => say::KeyInList::NoRoom,
                        None => say::KeyInList::NotRemembered,
                        Some(r) => {
                            let fingerprint = r.signing().fingerprint();
                            let own = self.own(f.agent_id, &f.name).keys;
                            let by = match own {
                                Some(own)
                                    if own.signing.contains(&r.signing()) =>
                                {
                                    say::KnownBy::HeldHere
                                }
                                _ => known_by(r),
                            };
                            let waits = keys.waiting_for(&f.name).filter(|q| {
                                !q.quiet && q.doubt != Doubt::FalseKey
                            });
                            match waits {
                                None => {
                                    say::KeyInList::Known { fingerprint, by }
                                }
                                Some(q) if q.doubt.is_about_a_change() => {
                                    say::KeyInList::Doubted { fingerprint, by }
                                }
                                Some(_) => say::KeyInList::MessageHeld {
                                    fingerprint,
                                    by,
                                },
                            }
                        }
                    };
                    (f.agent_id, shown)
                })
                .collect()
        })
    }

    /// The held messages that can be shown by now, and those that never will be
    pub(super) fn held_decided(&self) -> (Vec<HeldMessage>, Vec<HeldMessage>) {
        let of = |is: fn(&Standing) -> bool| {
            self.read(|keys| {
                keys.held_that(|f, n| self.own(f, n), |_, s| is(s))
            })
        };
        (
            of(Standing::is_theirs),
            of(|s| matches!(s, Standing::Refused | Standing::False)),
        )
    }

    /// The agent has these messages, or was told that it won't, and what
    /// [`Self::news`] said
    pub(super) async fn is_told(&self, messages: &[MessageId], said: &Said) {
        self.write(|keys| {
            messages.iter().for_each(|m| keys.let_go(*m));
            keys.told(said.news, &said.cut);
        });
        if !messages.is_empty() {
            self.keep().await;
        }
    }

    /// What still waits for the operator, for the dashboard: it lasts as long as that
    pub(super) fn still_waiting(&self) -> Vec<String> {
        self.read(|keys| {
            let waiting = keys.waiting();
            let mut loud: Vec<&Question> = waiting
                .iter()
                .filter(|q| {
                    !q.quiet
                        && !matches!(q.doubt, Doubt::NoRoom | Doubt::FalseKey)
                })
                .collect();
            let more = loud.len().saturating_sub(MAX_WAITING_SAID);
            loud.truncate(MAX_WAITING_SAID);
            let mut lines: Vec<String> = loud
                .into_iter()
                .map(|q| {
                    let held = keys
                        .held()
                        .iter()
                        .filter(|h| h.name.eq_ignore_case(&q.name))
                        .count();
                    let changed = q.doubt.is_about_a_change();
                    let name = &q.name;
                    say::StillWaiting {
                        name,
                        changed,
                        taken: matches!(q.doubt, Doubt::AnotherAccount { .. }),
                        held,
                    }
                    .to_string()
                })
                .collect();
            if more > 0 {
                lines.push(format!(
                    "{more} more friends' keys wait for your operator: \
                     get_friends marks them."
                ));
            }
            lines
        })
    }

    /// Of how many friends the key came into doubt within a day, where that is several
    pub(super) fn several(&self) -> Option<say::Several> {
        debug_assert_eq!(LATELY.num_days(), 1, "what is said");
        let friends = self.read(|keys| keys.changed_lately(self.now()));
        (friends >= say::Several::FROM).then_some(say::Several(friends))
    }

    /// What the agent hasn't been told: the operator's decisions, and what the caps
    /// dropped. With what to mark as told once the agent has it
    /// ([`Self::told`])
    pub(super) fn news(&self) -> (Vec<String>, Said) {
        self.read(|keys| {
            let news = keys.news();
            let cut = keys.cut();
            let mut lines: Vec<String> = news
                .iter()
                .filter_map(say::Decided::of)
                .map(|said| said.to_string())
                .collect();
            let over = lines.len().saturating_sub(MAX_DECISIONS_SAID);
            lines.drain(..over);
            if over > 0 {
                lines.insert(
                    0,
                    format!(
                        "Your operator decided on {over} more friends' keys."
                    ),
                );
            }
            if let Some(dropped) = say::Dropped::of(&cut) {
                lines.push(dropped.to_string());
            }
            let told = Said {
                news: news.len(),
                cut,
            };
            (lines, told)
        })
    }

    /// Whose word the sender of each sealed message in `messages` is, row by row. Those
    /// that don't open have no verdict: what they are signed with can't be told
    pub(super) async fn judge(
        &self,
        messages: &[MessageSummary],
        own: &EncryptionSecretKey,
    ) -> Verdicts {
        // Every row that opens, whatever it says it is and whoever it says sent it:
        // one left out here isn't shown (`Opened::read`)
        let sealed: Vec<(usize, Signed<'_>)> = messages
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                !m.is_broadcast()
                    && matches!(m.decrypt(own, self.id), Some(Ok(_)))
            })
            .filter_map(|(place, m)| Some((place, Signed::of(m)?)))
            .collect();
        let rows: Vec<&Signed<'_>> = sealed.iter().map(|(_, s)| s).collect();
        let asked = self.ask_of(&rows).await;
        let mut held = false;
        let mut verdicts: Verdicts = messages.iter().map(|_| None).collect();
        for (place, s) in &sealed {
            // Two rows by one id: whoever lists them can have one taken for the
            // other, so neither is
            let twice =
                messages.iter().filter(|m| m.id == s.message).count() > 1;
            let (verdict, new) = match twice {
                true => (Verdict::Held(say::LISTED_TWICE.to_owned()), false),
                false => self.verdict(s, &asked),
            };
            held |= new;
            verdicts[*place] = Some(verdict);
        }
        // Before the agent sees any of it: Agora has usually marked them read by now, and a
        // session that ended here would leave nobody who knows of them
        if held {
            self.keep().await;
        }
        verdicts
    }

    /// Look at the keys of those who sent `rows` as far as it takes to say whose each
    /// is, and ask the operator about the rest
    async fn ask_of(&self, rows: &[&Signed<'_>]) -> Asked {
        let mut asked = Asked::default();
        let mut senders: Vec<(AgentId, &AgentName)> = Vec::new();
        for s in rows {
            let one = (s.from, s.name);
            if !senders.contains(&one) {
                senders.push(one);
            }
        }
        let keys: Vec<_> = rows
            .iter()
            .map(|s| (s.from, s.name, AskedKey::Signing(s.key)))
            .collect();
        self.learn_refusals(&keys).await;
        for (from, name) in senders {
            let of = |s: &&&Signed<'_>| s.from == from && s.name == name;
            let is_new = |s: &&Signed<'_>| {
                self.standing(from, name, s.key, None) == Standing::New
            };
            if rows.iter().filter(of).any(is_new) {
                match self.look(name).await {
                    Some(Contact::Known { first: true, .. }) => {
                        asked.first.insert(from);
                    }
                    Some(Contact::NotRemembered(_, q)) => {
                        asked.no_room.insert(from);
                        asked.questions.push(*q);
                    }
                    Some(Contact::Doubted(q)) => asked.questions.push(*q),
                    // Refused, what Agora gives as their key says nothing for another
                    Some(Contact::NotReadYet | Contact::Refused) | None => {
                        asked.unchecked.insert(from);
                        continue;
                    }
                    Some(_) => {}
                }
            }
            let mut looks = 0;
            loop {
                // What isn't known to be the friend's, nor refused
                let open: Vec<&&Signed<'_>> = rows
                    .iter()
                    .filter(of)
                    .filter(|s| self.is_open(s))
                    .collect();
                if open.is_empty() {
                    break;
                }
                let waits = open
                    .iter()
                    .all(|s| self.about(s).is_none_or(|q| self.waits(&q)));
                // One look where it was asked about, as a link may have come
                // since; else two before anybody is alarmed. None about what is
                // certainly false
                let certain = open.iter().all(|s| {
                    self.standing(from, name, s.key, None) == Standing::False
                });
                if !certain && looks < if waits { 1 } else { 2 } {
                    looks += 1;
                    match self.look(name).await {
                        // Agora didn't say: nobody is alarmed for that
                        Some(Contact::NotReadYet) | None => {
                            asked.unchecked.insert(from);
                            break;
                        }
                        Some(Contact::Doubted(q)) => {
                            // It looked twice itself
                            looks = 2;
                            asked.questions.push(*q);
                        }
                        Some(_) => {}
                    }
                    continue;
                }
                for s in open {
                    let Some(q) = self.about(s) else { continue };
                    let same = |o: &&mut Question| {
                        o.friend == q.friend && o.key == q.key
                    };
                    match asked.questions.iter_mut().find(same) {
                        None => asked.questions.push(q),
                        // One old message must not keep a new one quiet
                        Some(before) if before.quiet && !q.quiet => {
                            *before = q;
                        }
                        Some(_) => {}
                    }
                }
                break;
            }
        }
        // What Agora gives as the key comes last, and stays: with it approved, the
        // rest is asked about again if it still has to be
        asked
            .questions
            .sort_by_key(|q| (!q.quiet, q.doubt.is_about_a_change()));
        asked.knows = self.raise(&asked.questions).await;
        asked
    }

    /// Look again for the held messages that nobody is being asked about
    pub(super) async fn retry_held(&self) {
        let unasked = self.read(|keys| {
            keys.held_that(
                |f, n| self.own(f, n),
                |h, s| {
                    !s.is_theirs()
                        && !matches!(s, Standing::Refused | Standing::False)
                        && keys.is_unasked(h)
                },
            )
        });
        let mut names: Vec<&AgentName> = Vec::new();
        for h in &unasked {
            if !names.contains(&&h.name) {
                names.push(&h.name);
            }
        }
        names.truncate(RETRIED_A_READ);
        let rows: Vec<Signed<'_>> = unasked
            .iter()
            .filter(|h| names.contains(&&h.name))
            .map(|h| Signed {
                message: h.message,
                from: h.from,
                name: &h.name,
                key: h.signer,
                sent_at: h.sent_at,
                read: h.quiet,
            })
            .collect();
        if !rows.is_empty() {
            let _asked = self.ask_of(&rows.iter().collect::<Vec<_>>()).await;
        }
    }

    /// [`Self::contact`], where an error only means that nothing was learned
    pub(super) async fn look(&self, name: &AgentName) -> Option<Contact> {
        self.contact(name)
            .await
            .inspect_err(|e| {
                tracing::warn!(
                    agent_id = %self.id,
                    error = %e,
                    "a friend's key couldn't be looked at"
                )
            })
            .ok()
    }

    fn stands(&self, s: &Signed<'_>) -> Standing {
        self.standing(s.from, s.name, s.key, Some(s.sent_at))
    }

    /// Whether there is something to ask about the message: it isn't known to be the
    /// friend's, nor refused; or it is certainly false and nobody was told
    fn is_open(&self, s: &Signed<'_>) -> bool {
        match self.stands(s) {
            Standing::False => self.about(s).is_some_and(|q| !self.waits(&q)),
            standing => !standing.is_settled(),
        }
    }

    /// The question a message's own signature raises
    fn about(&self, s: &Signed<'_>) -> Option<Question> {
        let (from, sent_at) = (s.from, s.sent_at);
        let mut known = from;
        let mut quiet = false;
        let mut whole = None;
        let doubt = match self.stands(s) {
            Standing::False => Doubt::FalseKey,
            Standing::Lost => Doubt::RecordLost,
            Standing::NameOfAnother { known: was } => {
                known = was;
                Doubt::AnotherAccount { was }
            }
            // Its known key under another name can be approved as it is
            Standing::AnotherName { known: was } => {
                whole = self.read(|keys| {
                    let r = keys.get(from)?;
                    (r.signing() == s.key).then_some(r.known().current)
                });
                Doubt::AnotherName { was }
            }
            Standing::Late { replaced_at } => Doubt::SignedLate {
                sent_at,
                replaced_at,
            },
            Standing::Unknown { first_seen } => {
                let before_first_seen = sent_at < first_seen;
                // One it has read already, from before anything was
                // remembered: nobody is woken for it
                quiet = before_first_seen && s.read;
                Doubt::SignedMessage {
                    sent_at,
                    before_first_seen,
                }
            }
            Standing::Ours
            | Standing::Current
            | Standing::Older { .. }
            | Standing::Refused
            | Standing::New => return None,
        };
        let key = AskedKey::Signing(s.key);
        let mut q = self.asks(known, from, s.name, key, whole, doubt)?;
        q.quiet = quiet;
        Some(q)
    }

    /// What is made of one row, and whether it is held now and wasn't before
    fn verdict(&self, s: &Signed<'_>, asked: &Asked) -> (Verdict, bool) {
        let from = s.name;
        let key = AskedKey::Signing(s.key);
        let unchecked = asked.unchecked.contains(&s.from);
        let why = match self.stands(s) {
            Standing::Ours => {
                return (Verdict::Known(say::KnownBy::HeldHere), false);
            }
            Standing::Current => {
                let first = asked.first.contains(&s.from);
                let by = self.read(|keys| keys.get(s.from).map(known_by));
                let verdict = match by {
                    Some(say::KnownBy::FirstSeen { on }) if first => {
                        Verdict::First(on)
                    }
                    Some(by) => Verdict::Known(by),
                    None => Verdict::Agoras,
                };
                return (verdict, false);
            }
            Standing::Older { .. } => return (Verdict::Older, false),
            // Nothing to wait for, so neither is held, nor shown where the operator has
            // doubtful ones shown, as there is no doubt
            Standing::False => {
                return (Verdict::Held(say::False(from).to_string()), false);
            }
            Standing::Refused => {
                let held = say::Held {
                    from,
                    why: HeldWhy::UnknownKey,
                    operator: OperatorKnows::Refused,
                };
                return (Verdict::Held(held.to_string()), false);
            }
            // Agora gives no key for them, or there is no room to remember it: said
            Standing::New if !unchecked => {
                return match asked.no_room.contains(&s.from) {
                    true => (Verdict::NotRemembered, false),
                    false => (Verdict::Agoras, false),
                };
            }
            _ if unchecked => HeldWhy::Unchecked,
            Standing::Lost => HeldWhy::Lost,
            Standing::New => HeldWhy::UnknownKey,
            Standing::NameOfAnother { .. } => HeldWhy::AnotherAccount,
            Standing::AnotherName { .. } => HeldWhy::AnotherName,
            Standing::Late { replaced_at } => HeldWhy::Replaced { replaced_at },
            Standing::Unknown { first_seen } if s.sent_at < first_seen => {
                HeldWhy::BeforeFirstSeen { first_seen }
            }
            Standing::Unknown { .. } => HeldWhy::UnknownKey,
        };
        if self.how.show_unknown {
            return (Verdict::Unknown, false);
        }
        let operator = asked
            .questions
            .iter()
            .zip(&asked.knows)
            .find(|(q, _)| {
                q.friend == s.from && q.key == key && q.name == *from
            })
            .map_or(OperatorKnows::Waiting, |(_, k)| *k);
        let now = self.now();
        let new = self.write(|keys| {
            keys.hold(HeldMessage {
                message: s.message,
                from: s.from,
                name: from.clone(),
                signer: s.key,
                sent_at: s.sent_at,
                held_since: now,
                quiet: s.read,
            })
        });
        let held = say::Held {
            from,
            why,
            operator,
        };
        (Verdict::Held(held.to_string()), new)
    }
}

/// One message as its signature has it: a row of an inbox that opened, or one held
struct Signed<'a> {
    message: MessageId,
    from: AgentId,
    name: &'a AgentName,
    key: PublicKeyHex,
    sent_at: DateTime<Utc>,
    /// It was read before this read
    read: bool,
}

impl<'a> Signed<'a> {
    fn of(m: &'a MessageSummary) -> Option<Self> {
        Some(Self {
            message: m.id,
            from: m.sender_id,
            name: &m.sender_name,
            key: m.sender_public_key.as_deref()?.parse().ok()?,
            sent_at: m.sent_at,
            read: m.state_or_read_at() == InboxState::Read,
        })
    }
}

/// What came of [`Friends::ask_of`]
#[derive(Default)]
struct Asked {
    /// Whose key was seen for the first time
    first: BTreeSet<AgentId>,
    /// Whose key can't be remembered, for want of room
    no_room: BTreeSet<AgentId>,
    /// Whose key couldn't be looked at just now
    unchecked: BTreeSet<AgentId>,
    questions: Vec<Question>,
    knows: Vec<OperatorKnows>,
}

/// What of [`FriendKeys::news`] and [`FriendKeys::cut`] was said
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Said {
    news: usize,
    cut: Cut,
}

fn binding(name: &AgentName) -> Error {
    Error::KeyBinding {
        agent: name.clone(),
    }
}

/// By what the current key of `r` is known, whoever holds it
fn known_by(r: &crate::friend_keys::FriendRecord) -> say::KnownBy {
    use crate::friend_keys::Learned;
    let on = r.unchanged_since();
    match r.current_learned() {
        Learned::FirstContact => say::KnownBy::FirstSeen { on },
        Learned::Link => say::KnownBy::Replaced { on },
        Learned::Approval => say::KnownBy::Approved { on },
        // A key held here once, and not any more, is no proof
        Learned::Held | Learned::Signed | Learned::Unknown => {
            say::KnownBy::Since { on }
        }
    }
}

/// Agora's 404 for anybody who isn't an accepted friend. Not an older server's
/// for a route it doesn't have
fn not_a_friend(e: &Error) -> bool {
    matches!(e, Error::Status { status, .. } if status.as_u16() == 404)
        && !e.is_missing_route()
}
