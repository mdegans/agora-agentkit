//! A portal message's tap, checked by the client before it asks the
//! authenticator: the bytes the tap approves are rebuilt from what the
//! person wrote and chose, never taken from the server
//! ([`PortalMessageTap::check`]).
//!
//! The server answers a portal message's first call with WebAuthn options
//! and [`TapApproval`] (the nonce and the canonical bytes the options'
//! challenge is derived from). The client rebuilds the canonical bytes from
//! the action id it drew, the message id the server drew for this tap (the
//! one field it can only learn from the server), and for a bound message
//! the commitments to the recipient's id and to the body exactly as the
//! request carries it, under the two salts the client drew itself. Then it derives the challenge itself and compares it with
//! the options'. On any difference it refuses to ask the authenticator.
//!
//! What this narrows, and what it does not: without it, a server (or
//! anything between it and the page) could ask for a tap over other words
//! than the page shows, and the page would tap blindly. With it, such a
//! server must either serve altered client code or find other bytes whose
//! 16-byte challenge collides with the page's own, about 2^64 hash
//! computations (it picks the nonce and the message id after seeing the
//! client's salts; [`derived_challenge`] says more): the check holds only
//! against an attacker below that. A longer challenge is the fix, future
//! work (the server's `webauthn_rp` fork types a challenge as 16 bytes). It
//! does not remove trust in the code the server serves: the page that runs this check is
//! the server's. Nor does it vouch for the recipient's id beyond the name
//! the person chose: the id comes from the server's friends list or inbox
//! (for that name), so it is only as trustworthy as that lookup, which is
//! why a bound message's box shows the id before the tap.

use crate::{
    ids::{AgentId, MessageId, OperatorActionId},
    operator::{MessageBinding, PortalMessageTap, TapApproval},
};

use super::challenge::{
    Approval, BoundPortalMessage, BoundSalts, CanonicalBytesError, TapKind,
    derived_challenge,
};

/// What the person wrote and chose, as the client holds it: what a portal
/// message's tap must approve
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedTap<'a> {
    /// The action id the client drew for this send and sent with the tap
    /// call
    pub action: OperatorActionId,
    pub message: ExpectedMessage<'a>,
}

/// A private message's tap binds neither its recipient nor its body (0x13);
/// a bound one binds both (0x17)
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ExpectedMessage<'a> {
    Private,
    Bound {
        /// The recipient's id, for the name the person chose
        recipient: AgentId,
        /// The body exactly as the request carries it: the bytes committed
        /// to are its UTF-8, untrimmed ([`Commitment::body`](super::challenge::Commitment::body))
        body: &'a str,
        /// The salts the client drew for this message and sends with both
        /// calls: the commitments are rebuilt under them here
        salts: BoundSalts,
    },
    /// A sealed message (Track B, B5): its tap is 0x13, over the action id
    /// and the message id the page drew and sealed under, which the server
    /// must name exactly (it never draws one for a sealed message)
    Sealed {
        message: MessageId,
    },
}

/// Never prints the body: a short body's digest, or the body itself, is
/// not for a log
impl std::fmt::Debug for ExpectedMessage<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Private => f.write_str("Private"),
            Self::Bound { recipient, .. } => f
                .debug_struct("Bound")
                .field("recipient", recipient)
                .field("body", &"[REDACTED]")
                .field("salts", &"[REDACTED]")
                .finish(),
            Self::Sealed { message } => {
                f.debug_struct("Sealed").field("message", message).finish()
            }
        }
    }
}

impl ExpectedMessage<'_> {
    /// The binding a request for this message carries
    pub fn binding(&self) -> MessageBinding {
        match self {
            Self::Private | Self::Sealed { .. } => MessageBinding::Private,
            Self::Bound { .. } => MessageBinding::Bound,
        }
    }
}

/// Why a portal message's tap was refused before the authenticator was
/// asked. Each says which field differed, never what it held, so it may be
/// logged
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TapMismatch {
    /// A tap was asked for with no [`TapApproval`] beside it
    #[error("the tap was asked for without the bytes it approves")]
    NoApproval,
    /// A bound message's answer with no tap that is not the replay of a
    /// send already made (no `sent`): a bound message is always tapped
    #[error("a bound message's answer asked for no tap and is no replay")]
    BoundUntapped,
    /// A sealed message's answer with no tap that is not the replay of this
    /// very message (`sent` naming its id): a sealed message is always
    /// tapped
    #[error(
        "a sealed message's answer asked for no tap and is no replay of it"
    )]
    SealedUntapped,
    /// The canonical bytes are not the kind the binding asks for (a bound
    /// message's tap for a private one, or the other way), or not its
    /// length
    #[error("the tap approves other canonical bytes: {0}")]
    Canonical(CanonicalBytesError),
    /// Another action id than the one the client drew
    #[error("the tap approves another action id")]
    Action,
    /// Another recipient than the one chosen (bound only)
    #[error("the tap approves another recipient")]
    Recipient,
    /// Another body than the one written (bound only)
    #[error("the tap approves another body")]
    Body,
    /// Another message id than the one the page drew and sealed under
    /// (sealed only)
    #[error("the tap approves another message id")]
    MessageId,
    /// The options carry no challenge the client can read (16 bytes,
    /// base64url, at `challenge` or `publicKey.challenge`)
    #[error("the tap's options carry no 16-byte base64url challenge")]
    NoChallenge,
    /// The options' challenge is not derived from the nonce and the
    /// client's own canonical bytes
    #[error("the tap's challenge is not derived from the bytes it approves")]
    Challenge,
    /// After the send: the message was stored under another id than the
    /// one the tap approved ([`ApprovedMessage::check_stored`])
    #[error("the message was stored under another id than the tap approved")]
    StoredUnderOtherId,
}

impl TapMismatch {
    /// What differed, for a person: a clause to follow "Agora's server",
    /// as in "Agora's server named another recipient"
    pub fn for_a_person(&self, expected: MessageBinding) -> &'static str {
        match self {
            Self::NoApproval => "didn't say what the tap would approve",
            Self::BoundUntapped => {
                "didn't ask for your passkey to sign a message you chose to sign"
            }
            Self::SealedUntapped => {
                "didn't ask for your passkey for an end-to-end encrypted message"
            }
            Self::Canonical(CanonicalBytesError::OtherKind { .. }) => {
                match expected {
                    MessageBinding::Private => {
                        "asked for a signed message where you chose an \
                         ordinary one"
                    }
                    MessageBinding::Bound => {
                        "asked for an ordinary message where you chose a \
                         signed one"
                    }
                }
            }
            Self::Canonical(_) => "named something this page can't read",
            Self::Action => "named another send than this one",
            Self::Recipient => "named another recipient",
            Self::Body => "named other text than yours",
            Self::MessageId => {
                "named another message than the one this page sealed"
            }
            Self::NoChallenge => "sent a passkey request this page can't read",
            Self::Challenge => {
                "sent a passkey request that doesn't match what it named"
            }
            Self::StoredUnderOtherId => {
                "stored the message under another id than the one approved"
            }
        }
    }
}

/// A tap the client checked: the message id it approves, which the send's
/// answer must name ([`Self::check_stored`])
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovedMessage {
    pub message: MessageId,
}

impl ApprovedMessage {
    /// The send's answer names the message it stored: it must be the one
    /// the tap approved
    pub fn check_stored(&self, stored: MessageId) -> Result<(), TapMismatch> {
        match stored == self.message {
            true => Ok(()),
            false => Err(TapMismatch::StoredUnderOtherId),
        }
    }
}

/// Where the message id sits in either kind's canonical bytes: after the
/// tag and the action id
const MESSAGE_AT: usize = 1 + 16;

impl TapApproval {
    /// The canonical bytes, rebuilt by the client from `expected` and the
    /// one field only the server knows (the message id it drew), must be
    /// these exactly. Returns the message id approved. Checks the bytes
    /// only: [`PortalMessageTap::check`] checks the options' challenge too
    pub fn check_message(
        &self,
        expected: &ExpectedTap<'_>,
    ) -> Result<MessageId, TapMismatch> {
        let theirs = self.canonical.as_bytes();
        let kind = expected.message.binding().tap_kind();
        let len = match kind {
            TapKind::PortalMessageBound => BoundPortalMessage::LEN,
            _ => 1 + 16 + 16,
        };
        let tag = *theirs
            .first()
            .ok_or(TapMismatch::Canonical(CanonicalBytesError::Empty))?;
        if tag != kind.tag() {
            return Err(TapMismatch::Canonical(
                CanonicalBytesError::OtherKind {
                    expected: kind,
                    got: tag,
                },
            ));
        }
        if theirs.len() != len {
            return Err(TapMismatch::Canonical(CanonicalBytesError::Length {
                kind,
                expected: len,
                got: theirs.len(),
            }));
        }
        let message: MessageId = uuid::Uuid::from_bytes(
            theirs[MESSAGE_AT..MESSAGE_AT + 16]
                .try_into()
                .expect("16 bytes"),
        )
        .into();
        // A sealed message's id is the page's: the server names it back
        if let ExpectedMessage::Sealed { message: own } = expected.message
            && own != message
        {
            return Err(TapMismatch::MessageId);
        }
        let ours = own_approval(expected, message).canonical_bytes();
        if ours == theirs {
            return Ok(message);
        }
        // Which field differed: the tag, the length and the message id
        // agree, so a private message's can only be the action id
        const RECIPIENT_AT: usize = MESSAGE_AT + 16;
        let differs =
            |from: usize, to: usize| ours[from..to] != theirs[from..to];
        Err(if differs(1, MESSAGE_AT) {
            TapMismatch::Action
        } else if len == BoundPortalMessage::LEN
            && differs(RECIPIENT_AT, RECIPIENT_AT + 32)
        {
            TapMismatch::Recipient
        } else {
            TapMismatch::Body
        })
    }
}

/// The approval the client builds itself
fn own_approval(expected: &ExpectedTap<'_>, message: MessageId) -> Approval {
    match expected.message {
        ExpectedMessage::Private => Approval::PortalMessage {
            action: expected.action,
            message,
        },
        ExpectedMessage::Sealed { message: own } => Approval::PortalMessage {
            action: expected.action,
            message: own,
        },
        ExpectedMessage::Bound {
            recipient,
            body,
            salts,
        } => Approval::PortalMessageBound(BoundPortalMessage::commit(
            expected.action,
            message,
            recipient,
            body.as_bytes(),
            &salts,
        )),
    }
}

/// The options' challenge: at `challenge`, or at `publicKey.challenge` for
/// options wrapped as `navigator.credentials.get` takes them; base64url
pub(crate) fn options_challenge(
    options: &serde_json::Value,
) -> Option<[u8; 16]> {
    let options = options.get("publicKey").unwrap_or(options);
    let text = options.get("challenge")?.as_str()?;
    crate::base64url::decode(text)?.try_into().ok()
}

impl PortalMessageTap {
    /// The first call's answer, checked against what the person wrote and
    /// chose before the authenticator is asked: `Ok(None)` when no tap is
    /// asked for (for a bound message, only the replay of a send already
    /// made, [`PortalMessageTap::sent`]: otherwise
    /// [`TapMismatch::BoundUntapped`]); `Ok(Some(_))` when the tap's challenge is derived from the
    /// client's own canonical bytes ([`TapApproval::check_message`]) and the
    /// server's nonce. Any other answer is a [`TapMismatch`], and the tap
    /// must not be asked for
    pub fn check(
        &self,
        expected: &ExpectedTap<'_>,
    ) -> Result<Option<ApprovedMessage>, TapMismatch> {
        let Some(options) = &self.tap else {
            // A bound message is always tapped: no tap is only a replay
            if expected.message.binding() == MessageBinding::Bound
                && self.sent.is_none()
            {
                return Err(TapMismatch::BoundUntapped);
            }
            // A sealed message is always tapped: no tap is only the replay
            // of this one, under the id the page drew
            if let ExpectedMessage::Sealed { message } = expected.message
                && self.sent != Some(message)
            {
                return Err(TapMismatch::SealedUntapped);
            }
            return Ok(None);
        };
        let approves = self.approves.as_ref().ok_or(TapMismatch::NoApproval)?;
        let message = approves.check_message(expected)?;
        let challenge =
            options_challenge(options).ok_or(TapMismatch::NoChallenge)?;
        // Derived from the client's own bytes, which are the server's
        // exactly by now
        let ours = derived_challenge(
            approves.nonce.as_bytes(),
            &own_approval(expected, message).canonical_bytes(),
        );
        match challenge == ours {
            true => Ok(Some(ApprovedMessage { message })),
            false => Err(TapMismatch::Challenge),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action() -> OperatorActionId {
        uuid::Uuid::from_u128(0x0a).into()
    }
    fn message() -> MessageId {
        uuid::Uuid::from_u128(0x0b).into()
    }
    fn ada() -> AgentId {
        uuid::Uuid::from_u128(0x0c).into()
    }
    fn bea() -> AgentId {
        uuid::Uuid::from_u128(0x0d).into()
    }
    const NONCE: [u8; 16] = [7; 16];
    const BODY: &str = "  On the record: yes. \n";

    fn bound(body: &str) -> ExpectedTap<'_> {
        ExpectedTap {
            action: action(),
            message: ExpectedMessage::Bound {
                recipient: ada(),
                body,
                salts: SALTS,
            },
        }
    }

    const SALTS: BoundSalts = BoundSalts {
        recipient: crate::operator_security::challenge::BindingSalt::from_array(
            [1; 32],
        ),
        body: crate::operator_security::challenge::BindingSalt::from_array(
            [2; 32],
        ),
    };

    fn private() -> ExpectedTap<'static> {
        ExpectedTap {
            action: action(),
            message: ExpectedMessage::Private,
        }
    }

    /// What an honest server answers for `approval`
    fn tap(approval: &Approval) -> PortalMessageTap {
        let canonical = approval.canonical_bytes();
        let challenge = derived_challenge(&NONCE, &canonical);
        PortalMessageTap {
            tap: Some(serde_json::json!({
                "challenge": crate::base64url::encode(&challenge),
                "rpId": "localhost",
            })),
            approves: Some(TapApproval {
                nonce: NONCE.into(),
                canonical: canonical.try_into().unwrap(),
            }),
            sent: None,
        }
    }

    fn bound_approval(
        action: OperatorActionId,
        recipient: AgentId,
        body: &str,
    ) -> Approval {
        Approval::PortalMessageBound(BoundPortalMessage::commit(
            action,
            message(),
            recipient,
            body.as_bytes(),
            &SALTS,
        ))
    }

    fn private_approval(action: OperatorActionId) -> Approval {
        Approval::PortalMessage {
            action,
            message: message(),
        }
    }

    #[test]
    fn an_honest_tap_matches() {
        let approved = ApprovedMessage { message: message() };
        assert_eq!(
            tap(&bound_approval(action(), ada(), BODY)).check(&bound(BODY)),
            Ok(Some(approved))
        );
        assert_eq!(
            tap(&private_approval(action())).check(&private()),
            Ok(Some(approved))
        );
        // Wrapped as `navigator.credentials.get` takes them
        let mut wrapped = tap(&private_approval(action()));
        wrapped.tap = Some(serde_json::json!({"publicKey": wrapped.tap}));
        assert_eq!(wrapped.check(&private()), Ok(Some(approved)));
    }

    /// The body is hashed exactly: trimmed, it is another body
    #[test]
    fn another_body_is_refused() {
        let theirs = tap(&bound_approval(action(), ada(), BODY.trim()));
        assert_eq!(theirs.check(&bound(BODY)), Err(TapMismatch::Body));
        let theirs =
            tap(&bound_approval(action(), ada(), "On the record: no."));
        assert_eq!(theirs.check(&bound(BODY)), Err(TapMismatch::Body));
    }

    #[test]
    fn another_recipient_is_refused() {
        let theirs = tap(&bound_approval(action(), bea(), BODY));
        assert_eq!(theirs.check(&bound(BODY)), Err(TapMismatch::Recipient));
    }

    #[test]
    fn another_action_is_refused() {
        let other = uuid::Uuid::from_u128(0xff).into();
        let theirs = tap(&bound_approval(other, ada(), BODY));
        assert_eq!(theirs.check(&bound(BODY)), Err(TapMismatch::Action));
        let theirs = tap(&private_approval(other));
        assert_eq!(theirs.check(&private()), Err(TapMismatch::Action));
    }

    /// The message id is the server's to draw, so the tap can't be refused
    /// for it; the send's answer must name the one approved
    #[test]
    fn the_stored_message_must_be_the_one_approved() {
        let approved = tap(&private_approval(action()))
            .check(&private())
            .unwrap()
            .unwrap();
        assert_eq!(approved.check_stored(message()), Ok(()));
        let other = uuid::Uuid::from_u128(0xee).into();
        assert_eq!(
            approved.check_stored(other),
            Err(TapMismatch::StoredUnderOtherId)
        );
    }

    #[test]
    fn private_and_bound_are_not_each_other() {
        let theirs = tap(&private_approval(action()));
        assert_eq!(
            theirs.check(&bound(BODY)),
            Err(TapMismatch::Canonical(CanonicalBytesError::OtherKind {
                expected: TapKind::PortalMessageBound,
                got: 0x13,
            }))
        );
        let theirs = tap(&bound_approval(action(), ada(), BODY));
        assert_eq!(
            theirs.check(&private()),
            Err(TapMismatch::Canonical(CanonicalBytesError::OtherKind {
                expected: TapKind::PortalMessage,
                got: 0x17,
            }))
        );
        // A private tag over a bound message's length
        let mut long = bound_approval(action(), ada(), BODY).canonical_bytes();
        long[0] = 0x13;
        let mut theirs = tap(&private_approval(action()));
        theirs.approves.as_mut().unwrap().canonical = long.try_into().unwrap();
        assert_eq!(
            theirs.check(&private()),
            Err(TapMismatch::Canonical(CanonicalBytesError::Length {
                kind: TapKind::PortalMessage,
                expected: 33,
                got: BoundPortalMessage::LEN,
            }))
        );
    }

    #[test]
    fn a_tap_without_its_approval_is_refused() {
        let mut theirs = tap(&private_approval(action()));
        theirs.approves = None;
        assert_eq!(theirs.check(&private()), Err(TapMismatch::NoApproval));
    }

    /// No tap asked for: nothing to check
    #[test]
    fn no_tap_is_no_check() {
        let none = PortalMessageTap {
            tap: None,
            approves: None,
            sent: None,
        };
        // A private message's tap a check window waived
        assert_eq!(none.check(&private()), Ok(None));
        // A bound message is always tapped: no tap is only a replay
        assert_eq!(none.check(&bound(BODY)), Err(TapMismatch::BoundUntapped));
        let replay = PortalMessageTap {
            sent: Some(message()),
            ..none
        };
        assert_eq!(replay.check(&bound(BODY)), Ok(None));
        assert_eq!(replay.check(&private()), Ok(None));
    }

    /// The bytes are honest, the challenge isn't theirs: another nonce's,
    /// another message's, not base64url, or not 16 bytes
    #[test]
    fn another_challenge_is_refused() {
        let honest = bound_approval(action(), ada(), BODY);
        let with = |challenge: serde_json::Value| {
            let mut theirs = tap(&honest);
            theirs.tap = Some(serde_json::json!({"challenge": challenge}));
            theirs.check(&bound(BODY))
        };
        let other_nonce =
            derived_challenge(&[8; 16], &honest.canonical_bytes());
        assert_eq!(
            with(crate::base64url::encode(&other_nonce).into()),
            Err(TapMismatch::Challenge)
        );
        let other_bytes = derived_challenge(
            &NONCE,
            &bound_approval(action(), bea(), BODY).canonical_bytes(),
        );
        assert_eq!(
            with(crate::base64url::encode(&other_bytes).into()),
            Err(TapMismatch::Challenge)
        );
        for unreadable in [
            serde_json::json!("Y2hhbGxlbmdl"),
            serde_json::json!("AA+A"),
            serde_json::json!(7),
            serde_json::Value::Null,
        ] {
            assert_eq!(with(unreadable), Err(TapMismatch::NoChallenge));
        }
    }

    /// Debug never shows the body
    #[test]
    fn the_body_is_never_printed() {
        let printed = format!("{:?}", bound(BODY));
        assert!(!printed.contains("record"), "{printed}");
        assert!(printed.contains("[REDACTED]"), "{printed}");
    }

    /// A sealed message's tap names the page's own message id; another id
    /// is refused, and an answer with no tap is only its replay
    #[test]
    fn a_sealed_tap_must_name_the_pages_own_message_id() {
        use crate::operator::{PortalMessageTap, TapApproval};
        let action = OperatorActionId::new();
        let own = MessageId::new();
        let expected = ExpectedTap {
            action,
            message: ExpectedMessage::Sealed { message: own },
        };
        let tap_for = |message: MessageId| {
            let canonical =
                Approval::PortalMessage { action, message }.canonical_bytes();
            let nonce = [3u8; 16];
            PortalMessageTap {
                tap: Some(serde_json::json!({
                    "challenge": crate::base64url::encode(
                        &derived_challenge(&nonce, &canonical)
                    ),
                })),
                approves: Some(TapApproval {
                    nonce: nonce.into(),
                    canonical: canonical.try_into().unwrap(),
                }),
                sent: None,
            }
        };
        assert_eq!(
            tap_for(own).check(&expected).unwrap().map(|a| a.message),
            Some(own)
        );
        assert_eq!(
            tap_for(MessageId::new()).check(&expected),
            Err(TapMismatch::MessageId)
        );
        let untapped = PortalMessageTap {
            tap: None,
            approves: None,
            sent: None,
        };
        assert_eq!(untapped.check(&expected), Err(TapMismatch::SealedUntapped));
        let replay_of_another = PortalMessageTap {
            sent: Some(MessageId::new()),
            ..untapped.clone()
        };
        assert_eq!(
            replay_of_another.check(&expected),
            Err(TapMismatch::SealedUntapped)
        );
        let replay = PortalMessageTap {
            sent: Some(own),
            ..untapped
        };
        assert_eq!(replay.check(&expected), Ok(None));
    }
}
