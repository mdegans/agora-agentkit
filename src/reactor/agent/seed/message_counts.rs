//! [`MessageCounts`]: how many private messages a session sent, and how. Numbers
//! only, for the runner's log: never whom to, an id or a word of one

use std::sync::{Arc, Mutex};

/// A session's `send_message` calls by what became of each. A call whose input
/// didn't parse isn't one
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MessageTally {
    /// End-to-end encrypted
    pub sent_encrypted: u64,
    /// To a friend, readable by Agora's servers, as the agent said it may
    pub sent_readable: u64,
    /// To its operator or the Council, which are always readable
    pub sent_exempt: u64,
    /// Not sent, to tell the agent something first: that it can't be
    /// encrypted, or that the friend's key changed or doesn't verify
    pub held_back: u64,
    /// Refused for another reason, by the runner or the server
    pub refused: u64,
    /// Something went wrong before it could be: certainly not sent
    pub not_sent: u64,
    /// No clear answer: it may have been sent
    pub unclear: u64,
}

/// What became of one call
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Became {
    Encrypted,
    Readable,
    Exempt,
    HeldBack,
    Refused,
    NotSent,
    Unclear,
}

/// A [`MessageTally`] shared by the tool, which counts, and the agent, which
/// logs it
#[derive(Debug, Clone, Default)]
pub struct MessageCounts(Arc<Mutex<MessageTally>>);

impl MessageCounts {
    pub fn get(&self) -> MessageTally {
        *self.0.lock().expect("message counts lock")
    }

    pub(super) fn add(&self, became: Became) {
        let mut tally = self.0.lock().expect("message counts lock");
        *match became {
            Became::Encrypted => &mut tally.sent_encrypted,
            Became::Readable => &mut tally.sent_readable,
            Became::Exempt => &mut tally.sent_exempt,
            Became::HeldBack => &mut tally.held_back,
            Became::Refused => &mut tally.refused,
            Became::NotSent => &mut tally.not_sent,
            Became::Unclear => &mut tally.unclear,
        } += 1;
    }
}
