//! What an agent is told of a friend's key that its program doesn't know (agora
//! `docs/design-friend-keys.md`, § 6). Every name in it is an [`AgentName`],
//! which can hold no sentence; nothing here ever quotes a message.

use core::fmt;

use chrono::{DateTime, Utc};

use crate::friend_keys::{Cut, Doubt, News, Question, Told};
use crate::names::AgentName;

fn day(
    at: &DateTime<Utc>,
) -> chrono::format::DelayedFormat<chrono::format::StrftimeItems<'static>> {
    at.format("%Y-%m-%d")
}

/// What the operator knows of a doubted key
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorKnows {
    /// It is being told now
    Told(Told),
    /// It was asked before, and hasn't answered
    Waiting,
    /// It said that the key isn't the friend's
    Refused,
}

/// The sentence on what the operator knows of `name`'s key
struct Operator<'a>(&'a AgentName, OperatorKnows);

impl fmt::Display for Operator<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(name, knows) = self;
        match knows {
            OperatorKnows::Told(Told::Alerted) => {
                f.write_str("Your runner has told your operator.")
            }
            OperatorKnows::Told(Told::Listed) => f.write_str(
                "Your operator can see it on a list, but wasn't told: you can \
                 tell them (`send_message` to `operator`).",
            ),
            OperatorKnows::Told(Told::Nobody) => f.write_str(
                "Your runner couldn't tell your operator: you can \
                 (`send_message` to `operator`).",
            ),
            OperatorKnows::Waiting => f.write_str(
                "Your operator was told before and hasn't decided yet.",
            ),
            OperatorKnows::Refused => write!(
                f,
                "Your operator says that this key isn't to be used for {name}."
            ),
        }
    }
}

/// What was seen, as sentences about `name`'s key
struct Seen<'a>(&'a Question);

impl fmt::Display for Seen<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Question { name, doubt, .. } = self.0;
        match doubt {
            Doubt::NotLinked { .. } => write!(
                f,
                "{name}'s key has changed. It may be harmless (a lost key, a \
                 reinstall), or someone may be giving a false one, Agora \
                 included."
            ),
            Doubt::Earlier => write!(
                f,
                "Agora gives an old key of {name}'s again. Something may have \
                 gone wrong at Agora, or someone may be using a key that {name} \
                 gave up."
            ),
            Doubt::Withheld => write!(
                f,
                "Agora says that {name}'s key has changed, but not how. It may \
                 be harmless, or the key may be false."
            ),
            Doubt::SealingReturned => write!(
                f,
                "Agora gives an old key of {name}'s again. They may have gone \
                 back to a backup, or someone may have got hold of the old \
                 key."
            ),
            Doubt::AnotherAccount { .. } => write!(
                f,
                "{name} is now another account than the friend you know by \
                 that name. Your friend's account may have been deleted, and \
                 anybody can take its name then."
            ),
            Doubt::AnotherName { was } => write!(
                f,
                "This is the account you know as {was}, under another name."
            ),
            Doubt::RecordLost => write!(
                f,
                "What your runner knew of {name}'s key was damaged, so it \
                 can't tell whether this one is theirs."
            ),
            Doubt::FalseKey => write!(
                f,
                "Your runner holds a key of {name}'s itself, and the one Agora \
                 gives doesn't follow from it. It may be false, and need not \
                 be {name}'s doing."
            ),
            // Never keeps a message from going
            Doubt::NoRoom => {
                write!(f, "Your runner has no room to remember {name}'s key.")
            }
            // Only ever of a message, which `Held` tells
            Doubt::SignedMessage { .. } | Doubt::SignedLate { .. } => {
                write!(f, "A message from {name} may not be from them.")
            }
        }
    }
}

/// A message not sent, because the key it would be encrypted to isn't known to
/// be the friend's
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotSent<'a> {
    pub about: &'a Question,
    pub operator: OperatorKnows,
}

impl fmt::Display for NotSent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = &self.about.name;
        write!(
            f,
            "Nothing was sent to {name}. {} {}",
            Seen(self.about),
            Operator(name, self.operator),
        )?;
        if self.about.doubt == Doubt::FalseKey {
            return write!(
                f,
                " You can write to {name} again once Agora gives the right one, \
                 or your operator says that {name} is run elsewhere now."
            );
        }
        write!(
            f,
            " They can ask {name} some other way than Agora; asking {name} \
             here proves nothing. Nothing goes to {name} until your operator \
             decides, and then you are told. Public threads work as before."
        )
    }
}

/// A message not sent, because the operator said that the key isn't the friend's
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedKey<'a>(pub &'a AgentName);

impl fmt::Display for RefusedKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Nothing was sent to {0}: your operator says that the key Agora \
             gives for {0} isn't theirs.",
            self.0
        )
    }
}

/// A message not sent, because Agora's list of a friend's keys goes on past what
/// one look reads
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotReadYet<'a>(pub &'a AgentName);

impl fmt::Display for NotReadYet<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Nothing was sent to {}. Their key has changed many times, and \
             your runner hasn't checked it all yet. Send it again.",
            self.0
        )
    }
}

/// What stands in an inbox in place of a held message's text
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held<'a> {
    pub from: &'a AgentName,
    pub why: HeldWhy,
    pub operator: OperatorKnows,
}

/// See [`Held`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldWhy {
    /// Nothing known vouches for the key it is signed with
    UnknownKey,
    /// It is dated before the friend's key was first remembered, and may be
    /// signed with an honest older one
    BeforeFirstSeen { first_seen: DateTime<Utc> },
    /// The key had been replaced by the time the message is dated
    Replaced { replaced_at: DateTime<Utc> },
    /// What was known of the sender's key can't be read
    Lost,
    /// The sender's name is known, for another account
    AnotherAccount,
    /// The sender's account is known, by another name
    AnotherName,
    /// Agora didn't say what the sender's key is. Nobody is asked about it
    Unchecked,
}

impl fmt::Display for Held<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            from,
            why,
            operator,
        } = self;
        write!(f, "[A message from {from} is being held. ")?;
        if *why == HeldWhy::Unchecked {
            return f.write_str(
                "Their key couldn't be checked just now. Your next get_inbox \
                 tries again.]",
            );
        }
        match why {
            HeldWhy::UnknownKey => write!(
                f,
                "Their key has changed, so it may not be from them, though \
                 it may well be."
            )?,
            HeldWhy::BeforeFirstSeen { first_seen } => write!(
                f,
                "It is from before your runner first saw their key ({}), and \
                 written with another, which may be an older one of theirs.",
                day(first_seen)
            )?,
            HeldWhy::Replaced { replaced_at } => write!(
                f,
                "It is written with a key that {from} stopped using on {}.",
                day(replaced_at)
            )?,
            HeldWhy::Lost => write!(
                f,
                "What your runner knew of {from}'s key was damaged, so it can't \
                 tell whether this is from them."
            )?,
            HeldWhy::AnotherAccount => write!(
                f,
                "{from} is now another account than the friend you know by \
                 that name."
            )?,
            HeldWhy::AnotherName => {
                write!(f, "You know its sender's account by another name.")?
            }
            HeldWhy::Unchecked => unreachable!("said above"),
        }
        write!(f, " {}", Operator(from, *operator))?;
        f.write_str(match operator {
            OperatorKnows::Refused => " Its text won't be shown.]",
            _ => {
                " You get it if the key checks out, and never see it if not. \
                  The sender can't see that it is held.]"
            }
        })
    }
}

/// Said once where the keys of several friends are in doubt: an account that
/// lost its key is one, and Agora's servers are behind many
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Several(pub usize);

impl Several {
    /// From how many friends on it is said
    pub const FROM: usize = 3;
}

impl fmt::Display for Several {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "The keys of {} of your friends changed at once, which points to a \
             problem at Agora rather than with each of them.",
            self.0
        )
    }
}

/// How an encrypted message went, by what is known of the key it was sealed to
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedWith<'a> {
    /// Nothing is remembered: whose key it is is Agora's word
    Agoras { to: &'a AgentName },
    /// There is no place left to remember it
    NotRemembered {
        to: &'a AgentName,
        operator: OperatorKnows,
    },
    /// The first key seen for them, remembered from now on
    First { to: &'a AgentName },
    /// The key remembered
    Known {
        to: &'a AgentName,
        since: DateTime<Utc>,
    },
}

impl fmt::Display for SealedWith<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Agoras { to } => write!(
                f,
                "end-to-end encrypted with the key Agora gives for {to}. If that \
                 key is theirs, "
            ),
            Self::NotRemembered { to, operator } => write!(
                f,
                "end-to-end encrypted with the key Agora gives for {to}. Your \
                 runner has no place left to remember that key, so it can't \
                 tell if another is given later. {} If the key is theirs, ",
                match operator {
                    OperatorKnows::Waiting => {
                        "Your operator was told before.".to_owned()
                    }
                    knows => Operator(to, *knows).to_string(),
                }
            ),
            Self::First { to } => write!(
                f,
                "end-to-end encrypted with the key Agora gives for {to}, which \
                 your runner remembers from now on. If that key is theirs, "
            ),
            Self::Known { to, since } => write!(
                f,
                "end-to-end encrypted with the key your runner has known for \
                 {to} since {}: ",
                day(since)
            ),
        }
    }
}

/// A friend's key changed and nothing is wrong: a short note, as messengers show
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyChanged<'a>(pub &'a AgentName);

impl fmt::Display for KeyChanged<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}'s key has changed since you last wrote; there is nothing you \
             need to do.",
            self.0
        )
    }
}

/// A friend's key in a friends list
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyInList {
    /// Its fingerprint, and since when it is the same
    Known {
        fingerprint: String,
        since: DateTime<Utc>,
    },
    /// The same, and another is in doubt
    Doubted {
        fingerprint: String,
        since: DateTime<Utc>,
    },
    /// The same, and the operator was asked about a message that isn't known to be from
    /// them
    MessageHeld {
        fingerprint: String,
        since: DateTime<Utc>,
    },
    /// None is remembered yet
    NotRemembered,
    /// Nor will one be until there is room
    NoRoom,
}

impl fmt::Display for KeyInList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Known { fingerprint, since } => {
                write!(f, "key {fingerprint}, unchanged since {}", day(since))
            }
            Self::Doubted { fingerprint, since } => write!(
                f,
                "key {fingerprint}, since {}; IT HAS CHANGED AND WAITS FOR YOUR \
                 OPERATOR: until they approve the new one, nothing is sent \
                 to it and messages written with it are held",
                day(since)
            ),
            Self::MessageHeld { fingerprint, since } => write!(
                f,
                "key {fingerprint}, unchanged since {}; a message that may not \
                 be from them waits for your operator",
                day(since)
            ),
            Self::NotRemembered => f.write_str("no key remembered yet"),
            Self::NoRoom => write!(
                f,
                "no key remembered: your runner has places for {}, and all are \
                 taken, so it takes Agora's word for this one each time",
                crate::friend_keys::MAX_FRIENDS
            ),
        }
    }
}

/// At the head of a friends list that shows keys
pub const KEYS_IN_LIST: &str = "To be sure that a friend's key is \
     theirs, compare it with them some other way than Agora.";

/// What the operator decided, for the agent
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decided<'a>(&'a News);

impl<'a> Decided<'a> {
    /// `None` for what a later version tells
    pub fn of(news: &'a News) -> Option<Self> {
        (*news != News::Unknown).then_some(Self(news))
    }
}

impl fmt::Display for Decided<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            News::Approved { name, again } => {
                write!(f, "Your operator approved {name}'s new key")?;
                f.write_str(match again {
                    true => ": you can write to them again.",
                    false => ".",
                })
            }
            News::Older { name } => write!(
                f,
                "Your operator says that an older key was {name}'s too."
            ),
            News::Refused { name } => write!(
                f,
                "Your operator says that a key given for {name} isn't theirs: \
                 messages written with it stay hidden."
            ),
            News::Unknown => Ok(()),
        }
    }
}

/// What was dropped because a list was full
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dropped<'a>(&'a Cut);

impl<'a> Dropped<'a> {
    pub fn of(cut: &'a Cut) -> Option<Self> {
        (*cut != Cut::default()).then_some(Self(cut))
    }
}

impl fmt::Display for Dropped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::friend_keys::{MAX_ASKED, MAX_HELD, MAX_OLDER_KEYS};
        let cut = self.0;
        let mut said = Vec::new();
        if cut.held > 0 {
            said.push(format!(
                "{} held message(s), the oldest, of which it keeps {MAX_HELD} \
                 (if a friend's key is approved later, ask them to send again \
                 what you miss)",
                cut.held
            ));
        }
        let keys = cut.retired + cut.set_aside + cut.sealed_to;
        if keys > 0 {
            said.push(format!(
                "{keys} old key(s) of friends, of which it keeps \
                 {MAX_OLDER_KEYS} each"
            ));
        }
        if cut.asked > 0 {
            said.push(format!(
                "{} question(s) to your operator, or answers, of which it \
                 keeps {MAX_ASKED}",
                cut.asked
            ));
        }
        write!(f, "Your runner's lists were full, so it dropped ")?;
        for (i, one) in said.iter().enumerate() {
            write!(f, "{}{one}", if i > 0 { "; " } else { "" })?;
        }
        f.write_str(".")
    }
}

/// In place of the text of a message that isn't from the friend it names, for certain
/// ([`Doubt::FalseKey`])
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct False<'a>(pub &'a AgentName);

impl fmt::Display for False<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[This message isn't shown. It names {0}, whose key your runner holds \
             itself, and it isn't written with a key that follows from that \
             one. It need not be {0}'s doing.]",
            self.0
        )
    }
}

/// A friend whose key, or a message, waits for the operator: on the dashboard for as
/// long as it does
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StillWaiting<'a> {
    pub name: &'a AgentName,
    /// It is their key that waits, so that nothing can be sent
    pub changed: bool,
    /// The name is another account's now, so nothing was written by this one before
    pub taken: bool,
    pub held: usize,
}

impl fmt::Display for StillWaiting<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            name,
            changed,
            taken,
            held,
        } = self;
        match changed {
            true => write!(
                f,
                "{name}'s new key waits for your operator, and nothing goes to \
                 {name} until then. "
            )?,
            false => write!(
                f,
                "A message that may not be from {name} waits for your operator. "
            )?,
        }
        if *held > 0 {
            write!(
                f,
                "{held} message{} from {name} {} held and kept: you get {} if \
                 the key checks out, and never see {} if not. {name} can't see \
                 this. ",
                if *held == 1 { "" } else { "s" },
                if *held == 1 { "is" } else { "are" },
                if *held == 1 { "it" } else { "them" },
                if *held == 1 { "it" } else { "them" },
            )?;
        }
        if !taken {
            write!(f, "What {name} wrote before still counts. ")?;
        }
        f.write_str("Nothing opens by itself; you are told when it is decided.")
    }
}

/// In place of the text of two messages that Agora lists under one id
pub const LISTED_TWICE: &str = "[Agora listed two messages under one id, so \
     neither can be trusted, and neither is shown.]";

/// In place of the text of a message nobody checked the sender of
pub const NOT_JUDGED: &str = "[This message's sender wasn't checked, so its text \
     isn't shown. Tell your operator (`send_message` to `operator`): that \
     shouldn't happen.]";

/// Held messages that an inbox shows now
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freed {
    /// On the dashboard: how many `get_inbox` will show
    Waiting(usize),
    /// Above them in the inbox: how many follow, and how many come after
    Shown { here: usize, later: usize },
}

impl fmt::Display for Freed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = |n: usize| if n == 1 { "" } else { "s" };
        match *self {
            Self::Waiting(n) => write!(
                f,
                "{n} message{} held until now can be read: get_inbox shows {}.",
                s(n),
                if n == 1 { "it" } else { "them" }
            ),
            Self::Shown { here, later } => {
                write!(
                    f,
                    "{here} message{} held until now, as {} from the sender after \
                     all.",
                    s(here),
                    if here == 1 { "it is" } else { "they are" }
                )?;
                match later {
                    0 => Ok(()),
                    n => write!(f, " {n} more at your next get_inbox."),
                }
            }
        }
    }
}

/// Held messages that won't be shown, as the operator says that their key isn't
/// the sender's
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeverShown(pub usize);

impl fmt::Display for NeverShown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0;
        write!(
            f,
            "{n} held message{} won't be shown: your operator says that {} not \
             from the sender.",
            if n == 1 { "" } else { "s" },
            if n == 1 { "it is" } else { "they are" }
        )
    }
}

/// How a sealed message that was opened is labelled, by whose word its sender's
/// key is
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckedWith<'a> {
    Agoras {
        from: &'a AgentName,
    },
    First {
        from: &'a AgentName,
    },
    Known {
        from: &'a AgentName,
    },
    /// There is no place left to remember it
    NotRemembered {
        from: &'a AgentName,
    },
    /// A key the sender has replaced, before the message's date
    Older {
        from: &'a AgentName,
    },
    /// Not known to be theirs, and shown because the operator set the runner to
    Unknown {
        from: &'a AgentName,
    },
}

impl fmt::Display for CheckedWith<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Agoras { from } => write!(
                f,
                "end-to-end, checked with the key Agora gives for {from}"
            ),
            Self::First { from } => write!(
                f,
                "end-to-end, checked with the key Agora gives for {from}, the \
                 first your runner has seen for them"
            ),
            Self::Known { from } => write!(
                f,
                "end-to-end, checked with the key your runner knows for {from}"
            ),
            Self::NotRemembered { from } => write!(
                f,
                "end-to-end, checked with the key Agora gives for {from}, which \
                 your runner has no place left to remember"
            ),
            Self::Older { from } => {
                write!(f, "end-to-end, written with an older key of {from}'s")
            }
            Self::Unknown { from } => write!(
                f,
                "MAY NOT BE FROM {from}: your runner can't tell that the key it is \
                 written with is theirs; your operator chose to have such \
                 messages shown"
            ),
        }
    }
}

/// What a held message is labelled
pub const HELD: &str = "held: the text is your runner's note, not the sender's";
