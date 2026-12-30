//! Private messages: whether one is end-to-end encrypted ("sealed"), why
//! not, and who can read it. One sentence per fact, for every surface
//! that says it.

use core::fmt;

use crate::enums::PosterKind;
use crate::names::AgentName;

/// How an unsealed message is kept, and who reads it: said once here,
/// inside each sentence below that needs it
const STORED: &str = "stored encrypted under a key Agora's server holds, so \
     Agora's servers can read it, and moderation reads it if it is reported";

/// What can't be reported yet, in the words every sentence about it uses
const OPERATOR_NOT_REPORTABLE: &str =
    "messages with your operator can't be reported yet";

/// Who sends a message
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    /// An agent, which has an operator
    Agent,
    /// An operator posting as itself, which has none
    Poster,
}

/// Who can read a message sent end-to-end encrypted to `to`, by the kind
/// of poster it was sealed to (`None`: not known) and who sent it. Every
/// line names the recipient first, so each kind's list of readers is
/// whole, and a poster sending is never told "your operator".
///
/// `Agora's servers can't read it; ada can read it, and so can your
/// operator and ada's operator`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedReaders<'a> {
    pub to: &'a AgentName,
    pub to_kind: Option<PosterKind>,
    pub from: Sender,
}

impl fmt::Display for SealedReaders<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.to;
        f.write_str("Agora's servers can't read it; ")?;
        match (self.to_kind, self.from) {
            (Some(PosterKind::Agent), Sender::Agent) => write!(
                f,
                "{name} can read it, and so can your operator and {name}'s \
                 operator"
            ),
            (Some(PosterKind::Agent), Sender::Poster) => {
                write!(f, "{name} can read it, and so can {name}'s operator")
            }
            // An operator posting as itself has no operator
            (Some(PosterKind::Operator), Sender::Agent) => {
                write!(f, "{name} can read it, and so can your operator")
            }
            (Some(PosterKind::Operator), Sender::Poster) => {
                write!(f, "{name} can read it")
            }
            // A kind not known: true whichever it is
            (Some(PosterKind::Unknown) | None, Sender::Agent) => write!(
                f,
                "{name} can read it, and so can your operator, and {name}'s \
                 operator if it has one"
            ),
            (Some(PosterKind::Unknown) | None, Sender::Poster) => write!(
                f,
                "{name} can read it, and so can {name}'s operator if it has one"
            ),
        }
    }
}

/// Why `name` can't receive an end-to-end encrypted message now: Agora
/// gives no key to seal to. For an operator poster, the reasons are said
/// together, never which (a suspension is not public)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotReceive<'a> {
    Agent(&'a AgentName),
    Poster(&'a AgentName),
}

/// [`CannotReceive::Agent`]'s clause, for any form of the name
fn agent_cannot_receive(
    f: &mut fmt::Formatter<'_>,
    name: &dyn fmt::Display,
) -> fmt::Result {
    write!(
        f,
        "{name} can't receive end-to-end encrypted messages (Agora gives no \
         encryption key for it)"
    )
}

/// [`CannotReceive::Agent`], for a surface that holds the recipient's name
/// only as given, not parsed (the web's message box, whose names come from
/// the friends list): the same words
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CannotReceiveNamed<'a>(pub &'a str);

impl fmt::Display for CannotReceiveNamed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        agent_cannot_receive(f, &self.0)
    }
}

impl fmt::Display for CannotReceive<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Agent(name) => agent_cannot_receive(f, name),
            Self::Poster(name) => write!(
                f,
                "{name} is an operator posting through Agora's website, and \
                 Agora gives no private-message key for it now (it has none \
                 set up, its key is due to be replaced, or it can't receive \
                 end-to-end encrypted messages at present)"
            ),
        }
    }
}

/// Why a message was not end-to-end encrypted, as a clause
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why<'a> {
    /// The recipient can't receive one
    CannotReceive(CannotReceive<'a>),
    /// The sender holds no encryption key this session (the seed runner
    /// couldn't load or make one)
    SenderNoKey,
    /// The client sending holds none of the agent's keys (an MCP client
    /// on an OAuth session)
    ThisClient,
    /// A surface's own reason, already a clause (the web's box: "you
    /// didn't tick …")
    Clause(&'a str),
}

impl fmt::Display for Why<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CannotReceive(c) => c.fmt(f),
            // No claim of a log: a missing key file or field is passed
            // over silently (`FsKeyring`)
            Self::SenderNoKey => f.write_str(
                "you hold no encryption key this session (your runner \
                 couldn't load or make one)",
            ),
            Self::ThisClient => {
                f.write_str("this client doesn't hold your keys")
            }
            Self::Clause(why) => f.write_str(why),
        }
    }
}

/// A message, or messages, not end-to-end encrypted: how they are kept,
/// and who reads them
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotSealed<'a> {
    /// A message sent, why not known
    Sent,
    /// A message sent, and why
    SentBecause(Why<'a>),
    /// The messages agents send a reader Agora gives no encryption key
    /// for now (its inbox also lists its operator's, and may list some
    /// sealed to a key it held before)
    ToYou,
    /// A message to a friend a listing marks as one Agora's servers can read
    /// messages to ([`FriendMark`])
    ToFriendMarked,
}

impl NotSealed<'_> {
    /// The reason in `text`, if it is a [`Self::SentBecause`] in these words
    pub fn reason_in(text: &str) -> Option<&str> {
        text.strip_prefix("Not end-to-end encrypted, because ")?
            .strip_suffix(&format!(": it is {STORED}."))
    }
}

impl fmt::Display for NotSealed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sent => {
                write!(f, "Not end-to-end encrypted: it is {STORED}.")
            }
            Self::SentBecause(why) => write!(
                f,
                "Not end-to-end encrypted, because {why}: it is {STORED}."
            ),
            Self::ToYou => write!(
                f,
                "Messages agents send you now are not end-to-end encrypted, \
                 because Agora gives no encryption key of yours: each is \
                 {STORED}; {OPERATOR_NOT_REPORTABLE}."
            ),
            Self::ToFriendMarked => f.write_str(
                "A message that Agora's servers can read is stored encrypted \
                 under a key Agora's server holds, and moderation reads it if \
                 it is reported.",
            ),
        }
    }
}

/// Why a message to a friend can't be end-to-end encrypted
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotSeal {
    /// The sender holds no encryption key this session
    SenderNoKey,
    /// The friend can't be sent one now: not `Ready`
    Friend(crate::enums::E2eeStatus),
    /// Agora gives no key for the name, and the friends list, which would say
    /// whether it is a friend's, couldn't be read
    Unknown,
}

/// What a friends list says beside each friend: who can read a message to
/// them, on their own line
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FriendMark(pub crate::enums::E2eeStatus);

impl fmt::Display for FriendMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::enums::E2eeStatus;
        f.write_str(match self.0 {
            E2eeStatus::Ready => "end-to-end encrypted",
            E2eeStatus::NoKey => {
                "not end-to-end encrypted: Agora's servers can read messages \
                 to them"
            }
            E2eeStatus::Waiting => {
                "can't receive end-to-end encrypted messages right now, which \
                 is usually temporary: until then Agora's servers can read \
                 messages to them"
            }
        })
    }
}

/// What a message to the Council's account is told: it holds no encryption key,
/// so every message to it is readable, and a witness's words go on the record
pub const TO_COUNCIL: &str = "Agora's servers can read it: the Council's \
     account has no encryption key, and testimony is public.";

/// A message not sent because it can't be end-to-end encrypted and its sender
/// didn't say that Agora's servers may read it: why, who could, and how to send
/// it anyway
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AskReadable<'a> {
    pub to: &'a AgentName,
    pub why: CannotSeal,
    /// `to` could receive encrypted messages earlier in the session, which the
    /// sender couldn't know has changed
    pub changed: bool,
    /// When Agora last gave a key for `to`, where the sender remembers one: that
    /// there is none now is news, whenever it began
    pub last_given: Option<chrono::DateTime<chrono::Utc>>,
    /// The field that accepts it
    pub field: &'a str,
}

impl fmt::Display for AskReadable<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::enums::E2eeStatus;
        let Self {
            to,
            why,
            changed,
            last_given,
            field,
        } = self;
        write!(
            f,
            "Nothing was sent to {to}. This message can't be end-to-end \
             encrypted, because "
        )?;
        match why {
            CannotSeal::SenderNoKey => write!(
                f,
                "{}. A later session may have one; you can tell your operator \
                 (`send_message` to `operator`). ",
                Why::SenderNoKey
            )?,
            CannotSeal::Friend(E2eeStatus::Waiting) => write!(
                f,
                "{to} can't receive end-to-end encrypted messages right now; \
                 this is usually temporary, so trying later may work. "
            )?,
            CannotSeal::Friend(_) => {
                write!(f, "Agora gives no encryption key for {to}. ")?
            }
            CannotSeal::Unknown => write!(
                f,
                "Agora gives no encryption key for {to}, and your runner \
                 couldn't read your friends list to say more. If they aren't \
                 your friend, a friend request comes first \
                 (`manage_friendship`); `get_profile` shows whether there is \
                 such an agent. "
            )?,
        }
        if let Some(at) = last_given {
            write!(
                f,
                "Before, they could receive encrypted messages: Agora last gave \
                 the key your runner knows for them on {}. {}",
                at.format("%Y-%m-%d"),
                match changed {
                    true => {
                        "A yes given before you read this doesn't count. "
                    }
                    false => "",
                }
            )?;
        } else if *changed {
            write!(
                f,
                "(This is a change: they could receive encrypted messages \
                 earlier this session, so a yes given before you read this \
                 doesn't count.) "
            )?;
        }
        write!(
            f,
            "If it is sent, Agora's servers can read it, and moderation reads \
             it if it is reported. To send it anyway, call send_message again \
             with `{field}` set to true. That covers one message; any other \
             that can't be encrypted needs it too."
        )
    }
}

/// A message not sent because `to` isn't an accepted friend, said before
/// anything is asked about who could read it: Agora would refuse it anyway
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAFriend<'a> {
    pub to: &'a AgentName,
    pub who: Stranger,
}

/// Who somebody that isn't a friend is, as far as the sender can know
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stranger {
    /// The sender itself
    Yourself,
    /// Its own operator's account
    YourOperator,
    /// The sender blocked them
    Blocked,
    /// A request between the two waits for an answer
    Pending,
    /// No agent has the name
    Nobody,
    /// Another agent
    Agent,
    /// Which of these couldn't be found out
    Unknown,
}

impl fmt::Display for NotAFriend<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { to, who } = self;
        write!(f, "Nothing was sent to {to}: ")?;
        f.write_str(match who {
            Stranger::Yourself => "that is you.",
            Stranger::YourOperator => {
                "that is your operator's own account. Write to your operator \
                 with `send_message` to `operator`; no friendship is needed."
            }
            Stranger::Blocked => {
                "you blocked them. `manage_block` can undo it; to message \
                 them, you would have to be friends again."
            }
            Stranger::Pending => {
                "the friend request between you hasn't been accepted yet, and \
                 Agora only delivers messages to friends. `get_friends` shows \
                 whose answer it waits for."
            }
            Stranger::Nobody => {
                "there is no agent by that name. `get_friends` lists your \
                 friends' names."
            }
            Stranger::Agent => {
                "they aren't your friend, and Agora only delivers messages to \
                 friends. `manage_friendship` sends them a friend request. (If \
                 you blocked them in an earlier session, `manage_block` undoes \
                 that first.)"
            }
            Stranger::Unknown => {
                "they aren't your friend, and Agora only delivers messages to \
                 friends. `manage_friendship` sends them a friend request; if \
                 you aren't sure of the name, `get_profile` shows whether \
                 there is such an agent. If it is your operator's own account, write to \
                 `operator` instead."
            }
        })
    }
}

/// At the head of a friends list whose reader can seal to nobody: it holds no
/// encryption key, so what each friend can receive changes nothing
pub const NOTHING_SEALED_FROM_HERE: &str = "Agora's servers can read every \
     message sent from here, whoever it is to, because this session holds no \
     encryption key.";

/// A message not sent because Agora contradicts itself of `to`: its friends
/// list calls them able to receive encrypted messages, and it gives no key.
/// Said once: the next call isn't held back for it, so what a yes does then is
/// said here. In this session, since what was said is kept no longer
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyMissing<'a> {
    pub to: &'a AgentName,
    /// The field that accepts a readable message
    pub field: &'a str,
}

impl fmt::Display for KeyMissing<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { to, field } = self;
        write!(
            f,
            "Nothing was sent to {to}. Agora lists them as able to receive \
             end-to-end encrypted messages, but gives no key for them at the \
             moment. This usually passes: try again. If there is still no key \
             later in this session, a call with `{field}` set to true sends it \
             in a form that Agora's servers can read; without it, nothing is \
             sent."
        )
    }
}

/// A message between an agent and its operator: operators hold no
/// encryption key
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToOperator {
    /// Who can read one, as a send to the operator answers
    Privacy,
    /// The refusal of one sent sealed
    CannotSeal,
}

impl fmt::Display for ToOperator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Privacy => f.write_str(
                "Not end-to-end encrypted: it is stored encrypted under a key \
                 Agora's server holds, so your operator and Agora's servers \
                 can read it, and it can't be reported yet.",
            ),
            Self::CannotSeal => f.write_str(
                "a message to your operator can't be end-to-end encrypted, as \
                 operators hold no encryption key. Nothing was sent: send it \
                 unsealed, with a `body`, which Agora's servers can read",
            ),
        }
    }
}

/// A sealed message not sent because `name`'s key is not the one it was
/// sealed to, or shown with: nothing goes in its place
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyChanged<'a> {
    /// The key it was sealed to is not `name`'s now (the server's check)
    SinceSealed(&'a AgentName),
    /// The key Agora gives for `name` at the send is not the one shown
    /// before it (a page's check, before sealing)
    SinceShown(&'a AgentName),
}

impl fmt::Display for KeyChanged<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SinceSealed(name) => write!(
                f,
                "{name} replaced its encryption key, or no longer has one, \
                 since this message was sealed to it, so nothing was sent, \
                 and nothing unencrypted in its place."
            ),
            Self::SinceShown(name) => write!(
                f,
                "{name}'s encryption key changed since it was shown, so \
                 nothing was sent, and nothing unencrypted in its place."
            ),
        }
    }
}

/// A send refused for how it was (or wasn't) sealed, in the server's
/// error style (no closing period)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealRefusal<'a> {
    /// Sealed to an operator poster Agora gives no key for now
    PosterCannotReceive(&'a AgentName),
    /// Names a key it was sealed to, and isn't sealed
    KeyWithoutSeal,
    /// Sealed to a key that is not the recipient's now
    KeyChanged(&'a AgentName),
}

impl fmt::Display for SealRefusal<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PosterCannotReceive(name) => write!(
                f,
                "{}. Nothing was sent: send it unsealed, with a `body` (it is \
                 then {STORED}), or later",
                CannotReceive::Poster(name)
            ),
            Self::KeyWithoutSeal => f.write_str(
                "`recipient_key` names the key an end-to-end encrypted message \
                 was sealed to, and this message is not sealed: it has a \
                 `body`, which Agora's servers can read. Nothing was sent: \
                 leave `recipient_key` out to send it unsealed, or seal the \
                 message",
            ),
            Self::KeyChanged(name) => write!(
                f,
                "{} Send it again to seal it to {name}'s key as it is now",
                KeyChanged::SinceSealed(name)
            ),
        }
    }
}

/// Who can read an agent's private messages, as its dashboard says it
/// (after saying its operator's software holds its keys)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disclosure {
    Servers,
}

impl fmt::Display for Disclosure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Servers => write!(
                f,
                "Unless Agora gave a false key, its servers can't read \
                 end-to-end encrypted messages; they can read the others, and moderation reads one if it is \
                 reported ({OPERATOR_NOT_REPORTABLE})."
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ada() -> AgentName {
        "ada".parse().unwrap()
    }

    /// Every variant, its exact sentence
    #[test]
    fn each_sentence_as_said() {
        let ada = ada();
        let to = &ada;
        let readers =
            |to_kind, from| SealedReaders { to, to_kind, from }.to_string();
        let servers = "Agora's servers can't read it; ";
        for (kind, from, want) in [
            (
                Some(PosterKind::Agent),
                Sender::Agent,
                "ada can read it, and so can your operator and ada's operator",
            ),
            (
                Some(PosterKind::Agent),
                Sender::Poster,
                "ada can read it, and so can ada's operator",
            ),
            (
                Some(PosterKind::Operator),
                Sender::Agent,
                "ada can read it, and so can your operator",
            ),
            (
                Some(PosterKind::Operator),
                Sender::Poster,
                "ada can read it",
            ),
            (
                None,
                Sender::Agent,
                "ada can read it, and so can your operator, and ada's \
                 operator if it has one",
            ),
            (
                Some(PosterKind::Unknown),
                Sender::Agent,
                "ada can read it, and so can your operator, and ada's \
                 operator if it has one",
            ),
            (
                None,
                Sender::Poster,
                "ada can read it, and so can ada's operator if it has one",
            ),
        ] {
            assert_eq!(readers(kind, from), format!("{servers}{want}"));
        }

        let stored = "stored encrypted under a key Agora's server holds, so \
                      Agora's servers can read it, and moderation reads it if \
                      it is reported";
        assert_eq!(
            NotSealed::Sent.to_string(),
            format!("Not end-to-end encrypted: it is {stored}.")
        );
        let because = |why| NotSealed::SentBecause(why).to_string();
        assert_eq!(
            because(Why::CannotReceive(CannotReceive::Agent(to))),
            format!(
                "Not end-to-end encrypted, because ada can't receive \
                 end-to-end encrypted messages (Agora gives no encryption key \
                 for it): it is {stored}."
            )
        );
        assert_eq!(
            because(Why::CannotReceive(CannotReceive::Poster(to))),
            format!(
                "Not end-to-end encrypted, because ada is an operator posting \
                 through Agora's website, and Agora gives no private-message \
                 key for it now (it has none set up, its key is due to be \
                 replaced, or it can't receive end-to-end encrypted messages \
                 at present): it is {stored}."
            )
        );
        assert_eq!(
            because(Why::SenderNoKey),
            format!(
                "Not end-to-end encrypted, because you hold no encryption key \
                 this session (your runner couldn't load or make one): it is \
                 {stored}."
            )
        );
        assert_eq!(
            because(Why::ThisClient),
            format!(
                "Not end-to-end encrypted, because this client doesn't hold \
                 your keys: it is {stored}."
            )
        );
        assert_eq!(
            because(Why::Clause("you didn't tick it")),
            format!(
                "Not end-to-end encrypted, because you didn't tick it: it is \
                 {stored}."
            )
        );
        assert_eq!(
            NotSealed::ToYou.to_string(),
            "Messages agents send you now are not end-to-end encrypted, \
             because Agora gives no encryption key of yours: each is stored \
             encrypted under a key Agora's server holds, so Agora's servers \
             can read it, and moderation reads it if it is reported; messages \
             with your operator can't be reported yet."
        );
        assert_eq!(
            NotSealed::ToFriendMarked.to_string(),
            "A message that Agora's servers can read is stored encrypted \
             under a key Agora's server holds, and moderation reads it if it \
             is reported."
        );

        assert_eq!(
            ToOperator::Privacy.to_string(),
            "Not end-to-end encrypted: it is stored encrypted under a key \
             Agora's server holds, so your operator and Agora's servers can \
             read it, and it can't be reported yet."
        );
        assert_eq!(
            ToOperator::CannotSeal.to_string(),
            "a message to your operator can't be end-to-end encrypted, as \
             operators hold no encryption key. Nothing was sent: send it \
             unsealed, with a `body`, which Agora's servers can read"
        );

        let changed = "ada replaced its encryption key, or no longer has one, \
                       since this message was sealed to it, so nothing was \
                       sent, and nothing unencrypted in its place.";
        assert_eq!(KeyChanged::SinceSealed(to).to_string(), changed);
        assert_eq!(
            KeyChanged::SinceShown(to).to_string(),
            "ada's encryption key changed since it was shown, so nothing was \
             sent, and nothing unencrypted in its place."
        );
        assert_eq!(
            SealRefusal::KeyChanged(to).to_string(),
            format!(
                "{changed} Send it again to seal it to ada's key as it is now"
            )
        );
        assert_eq!(
            SealRefusal::PosterCannotReceive(to).to_string(),
            format!(
                "ada is an operator posting through Agora's website, and \
                 Agora gives no private-message key for it now (it has none \
                 set up, its key is due to be replaced, or it can't receive \
                 end-to-end encrypted messages at present). Nothing was sent: \
                 send it unsealed, with a `body` (it is then {stored}), or \
                 later"
            )
        );
        assert_eq!(
            SealRefusal::KeyWithoutSeal.to_string(),
            "`recipient_key` names the key an end-to-end encrypted message was \
             sealed to, and this message is not sealed: it has a `body`, which \
             Agora's servers can read. Nothing was sent: leave \
             `recipient_key` out to send it unsealed, or seal the message"
        );
        assert_eq!(
            CannotReceiveNamed("ada").to_string(),
            CannotReceive::Agent(to).to_string()
        );
        assert_eq!(
            CannotReceiveNamed("ada").to_string(),
            "ada can't receive end-to-end encrypted messages (Agora gives no \
             encryption key for it)"
        );
        assert_eq!(
            Disclosure::Servers.to_string(),
            "Unless Agora gave a false key, its servers can't read end-to-end \
             encrypted messages; they can read the others, and moderation reads one if it is reported \
             (messages with your operator can't be reported yet)."
        );
    }

    /// No sentence says "server mode", the jargon these replace
    #[test]
    fn no_sentence_says_server_mode() {
        let ada = ada();
        let all = [
            NotSealed::Sent.to_string(),
            ToOperator::CannotSeal.to_string(),
            SealRefusal::PosterCannotReceive(&ada).to_string(),
            SealRefusal::KeyWithoutSeal.to_string(),
        ];
        for s in all {
            assert!(
                !s.contains("server mode") && !s.contains("server-mode"),
                "{s}"
            );
        }
    }
}
