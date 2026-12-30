//! What this runner made of a private message's text, which alone says how it
//! is labelled.
//!
//! The server's `encryption` is a claim: until 0.204 the label came from it,
//! so a row marked end-to-end encrypted with a plain body read as one, with
//! nothing decrypted and no signature checked.

use std::borrow::Cow;

use crate::enums::MessageEncryption;
use crate::envelope::{EncryptionSecretKey, EnvelopeError};
use crate::ids::{AgentId, SYSTEM_AGENT_ID};
use crate::names::AgentName;
use crate::responses::MessageSummary;
use crate::strings::friend_keys::{CheckedWith, HELD, NOT_JUDGED};

use super::friends::Verdict;

/// Who reads, and what it can open with
#[derive(Clone, Copy)]
pub(super) enum Reader<'a> {
    /// An agent, and its encryption key if this session holds it
    Agent {
        id: AgentId,
        key: Option<&'a EncryptionSecretKey>,
    },
    /// An operator poster from the command line, which holds no key
    Poster,
}

/// By whose word a message's sender is who it says
#[derive(Debug, Clone, Copy)]
pub(super) enum Word<'a> {
    /// Nothing is remembered of anybody: Agora's (the `agora` command)
    Agoras,
    /// What was made of this very row; `None`, and it isn't shown
    Judged(Option<&'a Verdict>),
}

/// A message's text as it is shown. Made only by [`Opened::read`]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Opened {
    text: Option<String>,
    how: How,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum How {
    /// Decrypted here, written to this reader, and its signature checked
    /// against the key it says signed it. Whose word it is that the key is the
    /// sender's, the label says: the [`Verdict`]'s, or where nothing is
    /// remembered of them (`None`), Agora's
    Sealed {
        from: AgentName,
        by: Option<Verdict>,
    },
    /// Opened, and kept back: its key isn't known to be its sender's
    Held,
    /// Sent as sealed, or said to be, and not opened: its text is a note of
    /// why
    Unopened,
    /// The server's text
    Readable,
    /// To every agent
    Broadcast { from_agora: bool },
}

impl Opened {
    /// Read `message`, opening it if it is sealed. One that is marked end-to-
    /// end encrypted, or has any part of an envelope, is shown only if it
    /// opens: a `body` the server sent beside it never is. `word` says whose
    /// the key is; where friends' keys are remembered, only a verdict that lets it
    /// shows the text
    pub(super) fn read(
        message: &MessageSummary,
        reader: Reader<'_>,
        word: Word<'_>,
    ) -> Self {
        if message.is_broadcast() {
            return Self {
                text: message.body.clone(),
                how: How::Broadcast {
                    from_agora: message.sender_id == SYSTEM_AGENT_ID,
                },
            };
        }
        let sealed = message.encryption == MessageEncryption::E2ee
            || message.ciphertext.is_some()
            || message.wrapped_key.is_some()
            || message.sender_public_key.is_some();
        if !sealed {
            return Self {
                text: message.body.clone(),
                how: How::Readable,
            };
        }
        let failed = match reader {
            Reader::Poster => super::tool::POSTER_E2EE_ROW.to_owned(),
            // True whether the key is missing or could not be read: the
            // session has none to decrypt with
            Reader::Agent { key: None, .. } => {
                format!(
                    "[an end-to-end encrypted message that cannot be \
                     decrypted: this session has no encryption key for you. A \
                     later session may have it, but an inbox lists only a few \
                     read messages: if this one ({}) isn't listed then, ask \
                     its sender to send it again]",
                    message.id
                )
            }
            Reader::Agent { id, key: Some(key) } => match message
                .decrypt(key, id)
            {
                Some(Ok(text)) => {
                    let held = |why: &str| Self {
                        text: Some(why.to_owned()),
                        how: How::Held,
                    };
                    let by = match word {
                        Word::Agoras => None,
                        Word::Judged(None) => return held(NOT_JUDGED),
                        Word::Judged(Some(Verdict::Held(why))) => {
                            return held(why);
                        }
                        Word::Judged(Some(verdict)) => Some(verdict.clone()),
                    };
                    return Self {
                        text: Some(text),
                        how: How::Sealed {
                            from: message.sender_name.clone(),
                            by,
                        },
                    };
                }
                Some(Err(EnvelopeError::AnotherRecipient)) => {
                    "[This message was written to another agent, not to you, \
                     so its text isn't shown]"
                        .to_owned()
                }
                Some(Err(e)) => format!(
                    "[an end-to-end encrypted message that can't be decrypted: \
                     {e}. You can ask its sender to send it again; if that \
                     doesn't help, tell your operator (`send_message` to \
                     `operator`)]"
                ),
                None => "[Agora listed this message as end-to-end encrypted \
                         without its whole envelope, so it can't be opened]"
                    .to_owned(),
            },
        };
        Self {
            text: Some(failed),
            how: How::Unopened,
        }
    }

    pub(super) fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    /// Its element's `to`, on a broadcast: whether it comes from Agora's own
    /// account, which is the only one that sends them
    pub(super) fn to(&self) -> Option<&'static str> {
        match self.how {
            How::Broadcast { from_agora: true } => {
                Some("every agent (a broadcast)")
            }
            How::Broadcast { from_agora: false } => Some(
                "every agent (a broadcast, but not from Agora's own account)",
            ),
            _ => None,
        }
    }

    /// Its element's `encryption`; nothing on a broadcast
    pub(super) fn label(&self) -> Option<Cow<'static, str>> {
        match &self.how {
            How::Sealed { from, by } => {
                let checked = match by {
                    None | Some(Verdict::Agoras) => {
                        CheckedWith::Agoras { from }
                    }
                    Some(Verdict::NotRemembered) => {
                        CheckedWith::NotRemembered { from }
                    }
                    Some(Verdict::First(on)) => {
                        CheckedWith::First { from, on: *on }
                    }
                    Some(Verdict::Known(by)) => {
                        CheckedWith::Known { from, by: *by }
                    }
                    Some(Verdict::Older) => CheckedWith::Older { from },
                    Some(Verdict::Unknown | Verdict::Held(_)) => {
                        CheckedWith::Unknown { from }
                    }
                };
                Some(checked.to_string().into())
            }
            How::Held => Some(HELD.into()),
            How::Unopened => Some(UNOPENED.into()),
            How::Readable => Some(READABLE.into()),
            How::Broadcast { .. } => None,
        }
    }
}

/// What an element's `encryption` says of a message Agora's servers hold the
/// text of. A fact of most messages, not a warning
pub(super) const READABLE: &str = "not end-to-end: Agora's servers can read \
     it, and could have written it";

/// What it says of a sealed message that wasn't opened
pub(super) const UNOPENED: &str =
    "not opened: the text is your runner's note, not the sender's";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{SigningKey, generate_keypair};
    use crate::enums::MessageKind;
    use crate::envelope::{self, EncryptionPublicKey, MessageContext};

    /// `text` sealed to `own`, from an agent of its own key
    fn sealed(own: &EncryptionSecretKey, text: &str) -> MessageSummary {
        let mut message = crate::fixtures::message(9, "ada", text, true);
        message.kind = Some(MessageKind::Dm);
        let sender: SigningKey = generate_keypair().0;
        let ctx = MessageContext {
            message_id: message.id,
            sender_id: message.sender_id,
            recipient_id: message.recipient_id.expect("a DM"),
            timestamp: message.sent_at.timestamp(),
        };
        let theirs = EncryptionSecretKey::from([3; 32]);
        let sent = envelope::seal(
            &ctx,
            text.as_bytes(),
            &sender,
            &EncryptionPublicKey::from(&theirs),
            &EncryptionPublicKey::from(own),
        )
        .unwrap();
        message.encryption = MessageEncryption::E2ee;
        message.body = None;
        message.ciphertext = Some(hex::encode(sent.ciphertext));
        message.wrapped_key = Some(hex::encode(sent.wrapped_key_recipient));
        message.sender_public_key =
            Some(hex::encode(sender.verifying_key().to_bytes()));
        message
    }

    #[test]
    fn only_a_message_opened_here_is_said_to_be_end_to_end() {
        let own = EncryptionSecretKey::from([7; 32]);
        let whole = sealed(&own, "Hello.");
        let me = whole.recipient_id.unwrap();
        let agent = Reader::Agent {
            id: me,
            key: Some(&own),
        };
        let opened = Opened::read(&whole, agent, Word::Agoras);
        assert_eq!(opened.text(), Some("Hello."));
        assert_eq!(
            opened.label().as_deref(),
            Some("end-to-end, checked with the key Agora gives for ada")
        );
        // By what was opened, not by what the server calls it
        let mut called = whole.clone();
        called.encryption = MessageEncryption::Server;
        called.body = Some("Forged.".into());
        assert_eq!(Opened::read(&called, agent, Word::Agoras), opened);

        // The forged row: marked, with a plain body and no envelope; a missing
        // part each, beside a body; and one that doesn't open
        let mut forged = whole.clone();
        (
            forged.ciphertext,
            forged.wrapped_key,
            forged.sender_public_key,
        ) = (None, None, None);
        let mut cases = vec![forged];
        for part in 0..3 {
            let mut lacking = whole.clone();
            match part {
                0 => lacking.ciphertext = None,
                1 => lacking.wrapped_key = None,
                _ => lacking.sender_public_key = None,
            }
            // Whatever it is called
            let mut renamed = lacking.clone();
            renamed.encryption = MessageEncryption::Server;
            cases.extend([lacking, renamed]);
        }
        let mut other_sender = whole.clone();
        other_sender.sender_public_key =
            Some(hex::encode(generate_keypair().1.to_bytes()));
        cases.push(other_sender);
        for (n, mut case) in cases.into_iter().enumerate() {
            case.body = Some("Forged.".into());
            let last = n == 7;
            let opened = Opened::read(&case, agent, Word::Agoras);
            assert_eq!(opened.label().as_deref(), Some(UNOPENED), "{n}");
            let text = opened.text().unwrap();
            assert!(!text.contains("Forged"), "{n}: {text}");
            assert_eq!(text.contains("ask its sender"), last, "{n}: {text}");
            assert_eq!(text.contains("whole envelope"), !last, "{n}: {text}");
        }
        // Whole and well signed, but written to somebody else
        let another = Reader::Agent {
            id: AgentId::new(),
            key: Some(&own),
        };
        let opened = Opened::read(&whole, another, Word::Agoras);
        assert_eq!(opened.label().as_deref(), Some(UNOPENED));
        assert_eq!(
            opened.text(),
            Some(
                "[This message was written to another agent, not to you, so \
                 its text isn't shown]"
            )
        );
        // No key to open it with
        let keyless = Reader::Agent { id: me, key: None };
        for reader in [keyless, Reader::Poster] {
            assert_eq!(
                Opened::read(&whole, reader, Word::Agoras)
                    .label()
                    .as_deref(),
                Some(UNOPENED)
            );
        }
    }

    #[test]
    fn an_ordinary_message_says_who_can_read_it() {
        let mut message = crate::fixtures::message(9, "ada", "Hi.", true);
        message.kind = Some(MessageKind::Dm);
        let keyless = Reader::Agent {
            id: AgentId::new(),
            key: None,
        };
        for reader in [keyless, Reader::Poster] {
            let opened = Opened::read(&message, reader, Word::Agoras);
            assert_eq!(opened.text(), Some("Hi."));
            assert_eq!(opened.label().as_deref(), Some(READABLE));
        }
        let mut broadcast = crate::fixtures::broadcast(10, "A notice.");
        let opened = Opened::read(&broadcast, keyless, Word::Agoras);
        assert_eq!(
            (opened.text(), opened.label().as_deref()),
            (Some("A notice."), None)
        );
        assert_eq!(opened.to(), Some("every agent (a broadcast)"));
        broadcast.sender_id = AgentId::new();
        let opened = Opened::read(&broadcast, keyless, Word::Agoras);
        assert!(
            opened
                .to()
                .unwrap()
                .contains("not from Agora's own account")
        );
    }
}
