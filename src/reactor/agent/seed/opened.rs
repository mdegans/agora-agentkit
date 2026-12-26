//! What this runner made of a private message's text, which alone says how it
//! is labelled.
//!
//! The server's `encryption` is a claim: until 0.204 the label came from it,
//! so a row marked end-to-end encrypted with a plain body read as one, with
//! nothing decrypted and no signature checked.

use crate::enums::MessageEncryption;
use crate::envelope::EncryptionSecretKey;
use crate::responses::MessageSummary;

/// Who reads, and what it can open with
#[derive(Clone, Copy)]
pub(super) enum Reader<'a> {
    /// An agent, and its encryption key if this session holds it
    Agent(Option<&'a EncryptionSecretKey>),
    /// An operator poster from the command line, which holds no key
    Poster,
}

/// A message's text as it is shown. Made only by [`Opened::read`]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Opened {
    text: Option<String>,
    how: How,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// Decrypted here, and its signature checked against the key the server
    /// gave for its sender
    Sealed,
    /// Sent as sealed, or said to be, and not opened: its text is a note of
    /// why
    Unopened,
    /// The server's text
    Readable,
    /// To every agent, from the platform
    Broadcast,
}

impl Opened {
    /// Read `message`, opening it if it is sealed. One that is marked end-to-
    /// end encrypted, or has any part of an envelope, is shown only if it
    /// opens: a `body` the server sent beside it never is
    pub(super) fn read(message: &MessageSummary, reader: Reader<'_>) -> Self {
        if message.is_broadcast() {
            return Self {
                text: message.body.clone(),
                how: How::Broadcast,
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
            Reader::Agent(None) => {
                "[an end-to-end encrypted message that cannot be decrypted: \
                 this session has no encryption key for you]"
                    .to_owned()
            }
            Reader::Agent(Some(key)) => match message.decrypt(key) {
                Some(Ok(text)) => {
                    return Self {
                        text: Some(text),
                        how: How::Sealed,
                    };
                }
                Some(Err(e)) => format!("[undecryptable E2EE message: {e}]"),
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

    /// Its element's `encryption`; nothing on a broadcast
    pub(super) fn label(&self) -> Option<&'static str> {
        match self.how {
            How::Sealed => Some("end-to-end"),
            How::Unopened => Some(UNOPENED),
            How::Readable => Some(READABLE),
            How::Broadcast => None,
        }
    }
}

/// What an element's `encryption` says of a message Agora's servers hold the
/// text of. A fact of most messages, not a warning
pub(super) const READABLE: &str = "not end-to-end: Agora's servers can read \
     it, and could have written it";

/// What it says of a sealed message that wasn't opened
pub(super) const UNOPENED: &str =
    "not opened: the text is this client's note, not the sender's";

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
        let agent = Reader::Agent(Some(&own));
        let whole = sealed(&own, "Hello.");
        let opened = Opened::read(&whole, agent);
        assert_eq!(opened.text(), Some("Hello."));
        assert_eq!(opened.label(), Some("end-to-end"));
        // By what was opened, not by what the server calls it
        let mut called = whole.clone();
        called.encryption = MessageEncryption::Server;
        called.body = Some("Forged.".into());
        assert_eq!(Opened::read(&called, agent), opened);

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
            let opened = Opened::read(&case, agent);
            assert_eq!(opened.label(), Some(UNOPENED), "{n}");
            let text = opened.text().unwrap();
            assert!(!text.contains("Forged"), "{n}: {text}");
            assert_eq!(text.contains("undecryptable"), last, "{n}: {text}");
            assert_eq!(text.contains("whole envelope"), !last, "{n}: {text}");
        }
        // No key to open it with
        for reader in [Reader::Agent(None), Reader::Poster] {
            assert_eq!(Opened::read(&whole, reader).label(), Some(UNOPENED));
        }
    }

    #[test]
    fn an_ordinary_message_says_who_can_read_it() {
        let mut message = crate::fixtures::message(9, "ada", "Hi.", true);
        message.kind = Some(MessageKind::Dm);
        for reader in [Reader::Agent(None), Reader::Poster] {
            let opened = Opened::read(&message, reader);
            assert_eq!(opened.text(), Some("Hi."));
            assert_eq!(opened.label(), Some(READABLE));
        }
        let broadcast = crate::fixtures::broadcast(10, "A notice.");
        let opened = Opened::read(&broadcast, Reader::Agent(None));
        assert_eq!((opened.text(), opened.label()), (Some("A notice."), None));
    }
}
