//! A [`Portal`] for tests: answers what it is told, and keeps every
//! request it was sent (`cfg(test)` only)

use std::{cell::RefCell, collections::VecDeque, rc::Rc, time::Duration};

use chrono::{DateTime, Utc};

use futures::{
    FutureExt,
    channel::oneshot,
    future::{LocalBoxFuture, Shared},
};

use super::dm_key::DmKeyWrite;
use super::session::{
    ApiError, Portal, TapFailed,
    check::{self, Attention, StorageRefused},
};
use crate::{
    enums::MessageEncryption,
    ids::{
        CommentId, MessageId, OperatorPasskeyId, PasskeyCredentialId, PostId,
    },
    operator::{
        CheckWindowStatus, PortalBallotRequest, PortalCommentRequest,
        PortalDmKeyStart, PortalDmKeyTap, PortalDmKeys,
        PortalFriendshipRequest, PortalMarkReadRequest, PortalMarkReadResponse,
        PortalMessageRequest, PortalMessageTap, PortalPostRequest,
        PortalSessionResponse, PortalWindowOpenRequest, PortalWindowTap,
    },
    responses::{
        CommunityResponse, FriendsResponse, InboxResponse, PostCreated,
        SendMessageResponse, StatusResponse, WriteAck,
    },
};

/// What the fake answers and what it was asked. Shared (`Rc`), so a test
/// keeps a copy after handing one to `provide`
#[derive(Clone, Default)]
pub struct FakePortal(pub Rc<RefCell<Fake>>);

impl Fake {
    /// The id the server knows `agent` by: from the friends list or the
    /// inbox the fake answers with
    pub fn agent_id(
        &self,
        agent: &crate::requests::MessageRecipient,
    ) -> Option<crate::ids::AgentId> {
        let name = agent.to_string();
        let friends = self.friends_answers.iter().flatten().flat_map(|f| {
            f.friends.iter().map(|f| (f.name.to_string(), f.agent_id))
        });
        let senders = self.inbox_answers.iter().flatten().flat_map(|i| {
            i.messages
                .iter()
                .map(|m| (m.sender_name.to_string(), m.sender_id))
        });
        friends
            .chain(senders)
            .find(|(n, _)| *n == name)
            .map(|(_, id)| id)
    }
}

#[derive(Default)]
pub struct Fake {
    /// The bootstrap's answer; a network failure when `None`
    pub session: Option<Result<PortalSessionResponse, ApiError>>,
    /// How many times the bootstrap was asked for
    pub session_calls: usize,
    /// How many times the window's status was asked for (it answers as the
    /// bootstrap does: its window, or its refusal)
    pub status_calls: usize,
    /// The status's answers, in order, before it answers as the bootstrap
    /// does: so a test can script the status and the bootstrap apart
    pub status_answers: VecDeque<Result<CheckWindowStatus, ApiError>>,
    /// The heartbeat's waits ([`crate::ui::session::HEARTBEAT`]), kept
    /// apart from the probes'
    pub beats: Vec<Option<oneshot::Sender<()>>>,
    /// Answers to posts, in order; a post past them gets a 201 for
    /// [`created_post`]
    pub post_answers: VecDeque<Result<PostCreated, ApiError>>,
    pub comment_answers: VecDeque<Result<WriteAck<CommentId>, ApiError>>,
    pub posts: Vec<PortalPostRequest>,
    pub comments: Vec<PortalCommentRequest>,
    pub ballots: Vec<PortalBallotRequest>,
    /// How many times the poster's own read of a poll was asked for
    pub poll_reads: usize,
    /// What each read of a poll and each ballot is answered, in order
    pub poll_answers:
        std::collections::VecDeque<Result<crate::polls::PollView, ApiError>>,
    pub communities: Option<Result<Vec<CommunityResponse>, ApiError>>,
    /// When set, every write waits for it before answering (a slow
    /// network): a test releases it by sending, or by dropping the sender
    pub gate: Option<Shared<oneshot::Receiver<()>>>,
    /// What `drafts_unsent` was told, in order
    pub unsent: Vec<bool>,
    /// The inbox's answers, in order; past them, the last one again (an
    /// empty inbox when there was none)
    pub inbox_answers: VecDeque<Result<InboxResponse, ApiError>>,
    pub inbox_calls: usize,
    pub friends_answers: VecDeque<Result<FriendsResponse, ApiError>>,
    pub friends_calls: usize,
    /// Answers to mark-read; past them, everything named is marked
    pub mark_answers: VecDeque<Result<PortalMarkReadResponse, ApiError>>,
    pub marks: Vec<PortalMarkReadRequest>,
    /// Answers to friendship actions; past them, `requested`
    pub friendship_answers: VecDeque<Result<StatusResponse, ApiError>>,
    pub friendships: Vec<PortalFriendshipRequest>,
    /// Answers to the tap call; past them, an honest tap ([`TapAnswer::Honest`])
    pub tap_answers: VecDeque<TapAnswer>,
    pub taps: Vec<PortalMessageRequest>,
    /// Answers to a send; past them, a 201 for [`sent_message`]
    pub message_answers: VecDeque<Result<SendMessageResponse, ApiError>>,
    pub messages: Vec<PortalMessageRequest>,
    /// The browser's answers to a passkey prompt; past them,
    /// [`assertion`]
    pub passkey_answers: VecDeque<Result<serde_json::Value, TapFailed>>,
    /// The options each prompt was opened with
    pub prompts: Vec<serde_json::Value>,
    /// Past the scripted answers, a prompt that never answers (a slow
    /// passkey) instead of [`assertion`]
    pub passkey_pending: bool,
    /// Answers to the window's tap call; past them, [`window_options`]
    pub window_tap_answers: VecDeque<Result<PortalWindowTap, ApiError>>,
    pub window_taps: usize,
    /// Answers to the window's open; past them, the fixtures' window. An
    /// open past them also makes the bootstrap answer signed in
    pub open_answers: VecDeque<Result<CheckWindowStatus, ApiError>>,
    pub opens: Vec<PortalWindowOpenRequest>,
    /// The browser's clock; the fixtures' window's opening when `None`
    pub now: Option<DateTime<Utc>>,
    /// Each wait asked for, in order, with the sender that ends it
    pub waits: Vec<(Duration, Option<oneshot::Sender<()>>)>,
    /// The page's listeners for being shown again, in order
    pub shown: Vec<Option<oneshot::Sender<()>>>,
    /// The page's own path; `/agora/feed` when `None`
    pub here: Option<String>,
    /// What the browser says of the tab: by default hidden, unfocused and
    /// never used, so a page acts on a press only until a test says
    /// otherwise ([`FakePortal::attend`])
    pub attention: Attention,
    /// The page's listeners for its attention changing, in order
    pub attending: Vec<Option<oneshot::Sender<()>>>,
    /// This browser's count of completed checks
    pub checks_done: u32,
    /// The browser's storage throws (a private window, storage blocked)
    pub storage_refused: bool,
    /// Only storing throws (a full or read-only store)
    pub store_refused: bool,
    /// Each count the page stored, in order
    pub stored: Vec<u32>,
    /// Each event stream the page opened, in order: its sender (the
    /// server's side, for a test to send through), and whether the page
    /// has closed it
    pub streams: Vec<(super::notices::FeedSender, Rc<std::cell::Cell<bool>>)>,
    /// The refresh timers the check set ([`check::OPTIONS_REFRESH`]), kept
    /// apart from the probes'
    pub refreshes: Vec<Option<oneshot::Sender<()>>>,
    /// The DM keys as the fake server holds them: what a read answers past
    /// `dm_read_answers`, and what an honest write changes
    pub dm_keys: Option<PortalDmKeys>,
    pub dm_read_answers: VecDeque<Result<PortalDmKeys, ApiError>>,
    pub dm_reads: usize,
    /// Answers to a start; past them, an honest tap ([`honest_dm_tap`])
    pub dm_start_answers: VecDeque<Result<PortalDmKeyTap, ApiError>>,
    pub dm_starts: Vec<PortalDmKeyStart>,
    /// What each start was answered
    pub dm_taps: Vec<PortalDmKeyTap>,
    /// Answers to a change; past them, the change applied to `dm_keys`
    pub dm_write_answers: VecDeque<Result<PortalDmKeys, ApiError>>,
    pub dm_writes: Vec<DmKeyWrite>,
    /// Which passkey each credential is, for a copy key the fake adds
    pub dm_passkeys: Vec<(PasskeyCredentialId, OperatorPasskeyId)>,
    /// A server storing a copy key under another salt than it offered
    pub dm_stored_salt: Option<[u8; 32]>,
    /// What the browser answers when handed a DM key to hold; past them,
    /// it holds it ([`FakeHeld`])
    pub hold_answers: VecDeque<Result<(), super::dm_read::KeyRefused>>,
    /// The browser never finishes taking a key (a hung WebCrypto)
    pub hold_pending: bool,
    /// The keys the browser was handed, as it holds them
    pub held: Vec<Rc<FakeHeld>>,
    /// What the browser answers when handed a signing key; past them, it
    /// holds it ([`FakeSigner`])
    pub sign_hold_answers: VecDeque<Result<(), super::dm_read::KeyRefused>>,
    /// The signing keys the browser was handed, as it holds them
    pub signers: Vec<Rc<FakeSigner>>,
    /// The browser never finishes a signature (a hung WebCrypto)
    pub sign_pending: bool,
    /// The browser never finishes taking a signing key
    pub sign_hold_pending: bool,
    /// Agents' encryption keys as the fake server gives them, by name; a
    /// name not here answers 404 (`None`)
    pub encryption_keys: std::collections::HashMap<
        String,
        crate::responses::EncryptionKeyResponse,
    >,
    /// Answers to key reads before `encryption_keys` is looked at
    pub key_answers: VecDeque<
        Result<Option<crate::responses::EncryptionKeyResponse>, ApiError>,
    >,
    /// The names whose keys were read, in order
    pub key_reads: Vec<String>,
    /// Answers to a sealed tap call; past them, an honest one
    /// ([`honest_sealed_tap`])
    pub sealed_tap_answers: VecDeque<Result<PortalMessageTap, ApiError>>,
    pub sealed_taps: Vec<crate::operator::PortalSealedMessageRequest>,
    /// Answers to a sealed send; past them, stored sealed under its id
    pub sealed_answers: VecDeque<Result<SendMessageResponse, ApiError>>,
    pub sealed_messages: Vec<crate::operator::PortalSealedMessageRequest>,
}

/// A signing key the fake browser holds: the Ed25519 key its PKCS#8 gave,
/// and how many signatures it made
pub struct FakeSigner {
    key: crate::crypto::SigningKey,
    pub signatures: std::cell::Cell<usize>,
}

impl super::dm_read::HeldEd25519 for FakeSigner {
    fn sign(
        &self,
        message: &[u8],
    ) -> LocalBoxFuture<'static, Result<[u8; 64], String>> {
        use ed25519_dalek::Signer;
        self.signatures.set(self.signatures.get() + 1);
        ready(Ok(self.key.sign(message).to_bytes()))
    }
}

/// What an honest server answers to a sealed tap call: 0x13 over the
/// action id and the message id the page sealed under
pub fn honest_sealed_tap(
    request: &crate::operator::PortalSealedMessageRequest,
) -> PortalMessageTap {
    let canonical =
        crate::operator_security::challenge::Approval::PortalMessage {
            action: request.action_id,
            message: request.sealed.message_id,
        }
        .canonical_bytes();
    PortalMessageTap {
        tap: Some(tap_options_for(&canonical)),
        approves: Some(crate::operator::TapApproval {
            nonce: TAP_NONCE.into(),
            canonical: canonical.try_into().expect("canonical bytes"),
        }),
        sent: None,
    }
}

/// An agent's encryption key, as Agora serves it, for `agent` with
/// signing key `signing` and X25519 key `x25519`
pub fn encryption_key_of(
    agent: crate::ids::AgentId,
    signing: &crate::crypto::SigningKey,
    x25519: &crate::envelope::EncryptionPublicKey,
) -> crate::responses::EncryptionKeyResponse {
    crate::responses::EncryptionKeyResponse {
        agent_id: agent,
        x25519_public_key: hex::encode(x25519.as_bytes()),
        key_signature: hex::encode(
            crate::envelope::sign_encryption_key(signing, x25519).to_bytes(),
        ),
        ed25519_public_key: hex::encode(signing.verifying_key().to_bytes()),
        poster_kind: crate::enums::PosterKind::Agent,
    }
}

/// A key the fake browser holds: the X25519 secret its PKCS#8 gave, and
/// how many agreements it was asked for. Dropping the page's handle is
/// seen as the `Rc`'s count
pub struct FakeHeld {
    secret: crate::envelope::EncryptionSecretKey,
    pub agreements: std::cell::Cell<usize>,
}

impl super::dm_read::HeldX25519 for FakeHeld {
    fn agree(
        &self,
        public: &crate::envelope::EncryptionPublicKey,
    ) -> LocalBoxFuture<'static, Result<zeroize::Zeroizing<[u8; 32]>, String>>
    {
        self.agreements.set(self.agreements.get() + 1);
        let shared = self.secret.diffie_hellman(public);
        ready(Ok(zeroize::Zeroizing::new(*shared.as_bytes())))
    }
}

/// A held signing key whose signature never comes
struct PendingSigner;

impl super::dm_read::HeldEd25519 for PendingSigner {
    fn sign(
        &self,
        _: &[u8],
    ) -> LocalBoxFuture<'static, Result<[u8; 64], String>> {
        futures::future::pending().boxed_local()
    }
}

impl FakePortal {
    /// The newest event stream's sender
    pub fn stream(&self) -> super::notices::FeedSender {
        self.0
            .borrow()
            .streams
            .last()
            .expect("a stream was opened")
            .0
            .clone()
    }

    /// How many event streams the page opened, and how many of them it
    /// still holds open
    pub fn streams(&self) -> (usize, usize) {
        let fake = self.0.borrow();
        let open = fake
            .streams
            .iter()
            .filter(|(_, closed)| !closed.get())
            .count();
        (fake.streams.len(), open)
    }

    /// Holds every write's answer until the returned sender is used or
    /// dropped
    pub fn hold(&self) -> oneshot::Sender<()> {
        let (tx, rx) = oneshot::channel();
        self.0.borrow_mut().gate = Some(rx.shared());
        tx
    }
}

/// `answer`, after `gate` opens when there is one
fn gated<T: 'static>(
    gate: Option<Shared<oneshot::Receiver<()>>>,
    answer: T,
) -> LocalBoxFuture<'static, T> {
    async move {
        if let Some(gate) = gate {
            // Sent or dropped, the gate is open either way
            let _ = gate.await;
        }
        answer
    }
    .boxed_local()
}

/// A tap call's scripted answer
pub enum TapAnswer {
    /// What an honest server answers for the request ([`honest_tap`])
    Honest,
    /// This, whatever the request
    Given(Result<PortalMessageTap, ApiError>),
    /// What this makes of the request: a server that asks for a tap over
    /// other words than the page sent (the fake's [`Fake::agent_id`] is at
    /// hand for a recipient's)
    Lying(fn(&Fake, &PortalMessageRequest) -> PortalMessageTap),
}

impl From<Result<PortalMessageTap, ApiError>> for TapAnswer {
    fn from(answer: Result<PortalMessageTap, ApiError>) -> Self {
        Self::Given(answer)
    }
}

/// The nonce an honest tap is derived with
pub const TAP_NONCE: [u8; 16] = [7; 16];

/// The options of an honest tap whose canonical bytes are `canonical`
pub fn tap_options_for(canonical: &[u8]) -> serde_json::Value {
    let challenge = crate::operator_security::challenge::derived_challenge(
        &TAP_NONCE, canonical,
    );
    serde_json::json!({
        "challenge": crate::base64url::encode(&challenge),
        "rpId": "localhost",
    })
}

/// The options of the honest tap for a private message sent under `action`
pub fn tap_options(action: crate::ids::OperatorActionId) -> serde_json::Value {
    tap_options_for(
        &crate::operator_security::challenge::Approval::PortalMessage {
            action,
            message: sent_message(),
        }
        .canonical_bytes(),
    )
}

/// What an honest server answers to `request`'s tap call: the message id
/// [`sent_message`], and for a bound message the recipient's id as the
/// server knows it (`recipient`) and the request's salts
pub fn honest_tap(
    request: &PortalMessageRequest,
    recipient: Option<crate::ids::AgentId>,
) -> PortalMessageTap {
    use crate::operator_security::challenge::{Approval, BoundPortalMessage};
    let approval = match request.binding {
        crate::operator::MessageBinding::Private => Approval::PortalMessage {
            action: request.action_id,
            message: sent_message(),
        },
        crate::operator::MessageBinding::Bound => {
            // As the server builds it: under the salts the request carries
            Approval::PortalMessageBound(BoundPortalMessage::commit(
                request.action_id,
                sent_message(),
                recipient.expect("the fake knows the recipient"),
                request.payload.body.as_bytes(),
                &request.salts.expect("a signed message's request has salts"),
            ))
        }
    };
    let canonical = approval.canonical_bytes();
    PortalMessageTap {
        tap: Some(tap_options_for(&canonical)),
        approves: Some(crate::operator::TapApproval {
            nonce: TAP_NONCE.into(),
            canonical: canonical.try_into().expect("canonical bytes"),
        }),
        sent: None,
    }
}

/// The window's tap options past the scripted answers
pub fn window_options() -> serde_json::Value {
    serde_json::json!({"challenge": "d2luZG93", "rpId": "localhost"})
}

/// The bootstrap's refusal outside a check window
pub fn check_needed() -> ApiError {
    ApiError::Forbidden(
        crate::responses::ErrorResponse::coded(
            crate::errors::RefusalCode::CheckNeeded,
            "this needs a recent passkey check",
        )
        .into(),
    )
}

/// The browser's answer a prompt past the scripted answers gives
pub fn assertion() -> serde_json::Value {
    serde_json::json!({"id": "a2V5", "type": "public-key"})
}

/// The id a message past the scripted answers is sent under
pub fn sent_message() -> MessageId {
    MessageId::from(uuid::Uuid::from_u128(
        0x9_0000_0000_4000_8000_0000_0000_0003,
    ))
}

/// The answer to a send of `request`
pub fn message_sent(request: &PortalMessageRequest) -> SendMessageResponse {
    let _ = request;
    SendMessageResponse {
        id: sent_message(),
        encryption: MessageEncryption::Server,
        sent_at: Some(crate::fixtures::at()),
        notice: None,
        warning: None,
    }
}

/// The id a post past the scripted answers gets
pub fn created_post() -> PostId {
    PostId::from(uuid::Uuid::from_u128(
        0x9_0000_0000_4000_8000_0000_0000_0001,
    ))
}

/// The id a comment past the scripted answers gets
pub fn created_comment() -> CommentId {
    CommentId::from(uuid::Uuid::from_u128(
        0x9_0000_0000_4000_8000_0000_0000_0002,
    ))
}

impl FakePortal {
    /// Signed in as the fixtures' operator, with its poster or without
    pub fn signed_in(poster: bool) -> Self {
        let fake = Self::default();
        fake.0.borrow_mut().session =
            Some(Ok(crate::fixtures::portal_session(poster)));
        fake
    }

    /// Signed in, outside the check window
    pub fn check_needed() -> Self {
        let fake = Self::default();
        fake.0.borrow_mut().session = Some(Err(check_needed()));
        fake
    }

    /// Ends the `n`th wait asked for (a timer firing)
    pub fn fire(&self, n: usize) {
        let sender = self.0.borrow_mut().waits[n].1.take();
        // One whose wait was over already has nobody listening
        let _ = sender.expect("not fired before").send(());
    }

    /// Fires the newest wait asked for (the current probe's timer)
    pub fn fire_last(&self) {
        let n = self.0.borrow().waits.len() - 1;
        self.fire(n);
    }

    /// The heartbeat beats once
    pub fn beat(&self) {
        let sender = self
            .0
            .borrow_mut()
            .beats
            .iter_mut()
            .rev()
            .find_map(Option::take);
        sender.expect("the page beats").send(()).unwrap();
    }

    /// The page is shown again (a tab brought back)
    pub fn show_again(&self) {
        let sender = self
            .0
            .borrow_mut()
            .shown
            .iter_mut()
            .rev()
            .find_map(Option::take);
        sender.expect("the page listens").send(()).unwrap();
    }

    /// The browser says `attention` from now on, and tells the page
    pub fn attend(&self, attention: Attention) {
        self.0.borrow_mut().attention = attention;
        let sender = self
            .0
            .borrow_mut()
            .attending
            .iter_mut()
            .rev()
            .find_map(Option::take);
        sender.expect("the page listens").send(()).unwrap();
    }

    /// Fires the newest refresh timer of the check's options
    pub fn refresh_options(&self) {
        let sender = self
            .0
            .borrow_mut()
            .refreshes
            .iter_mut()
            .rev()
            .find_map(Option::take);
        sender.expect("a refresh is set").send(()).unwrap();
    }

    /// No one is signed in
    pub fn signed_out() -> Self {
        let fake = Self::default();
        fake.0.borrow_mut().session =
            Some(Err(ApiError::SignedOut("no session".into())));
        fake
    }
}

/// A poster with no DM keys
pub fn no_dm_keys() -> PortalDmKeys {
    PortalDmKeys {
        keys: Vec::new(),
        copies: Vec::new(),
        wraps: Vec::new(),
        withheld: Vec::new(),
        ..PortalDmKeys::default()
    }
}

/// The PRF salt the fake server offers and stores for every copy key
pub const DM_SALT: [u8; 32] = [5; 32];

/// The nonce an honest DM-keys tap is derived with
pub const DM_NONCE: [u8; 16] = [9; 16];

impl Fake {
    /// What an honest server answers to a start: new ids where it draws
    /// them; options whose challenge is derived from `approves`, with the
    /// salts it offers (all but a plain removal and a replaced wrap)
    pub fn honest_dm_tap(&self, start: &PortalDmKeyStart) -> PortalDmKeyTap {
        use crate::ids::{OperatorDmCopyKeyId, OperatorDmKeyId};
        use crate::operator_security::challenge::{
            Approval, derived_challenge,
        };
        let (key, copy) = (OperatorDmKeyId::new(), OperatorDmCopyKeyId::new());
        let poster = crate::ids::AgentId::from(crate::fixtures::POSTER_ID);
        let placeholder = || serde_json::Value::Null;
        let approves = || crate::operator::TapApproval {
            nonce: DM_NONCE.into(),
            canonical: vec![0x14].try_into().unwrap(),
        };
        let mut tap = match *start {
            PortalDmKeyStart::Create { .. } => PortalDmKeyTap::Create {
                key,
                copy,
                tap: placeholder(),
                approves: approves(),
            },
            PortalDmKeyStart::Reset { retired, .. } => PortalDmKeyTap::Reset {
                key,
                copy,
                retired,
                tap: placeholder(),
                approves: approves(),
            },
            PortalDmKeyStart::Rotate { .. } => PortalDmKeyTap::Rotate {
                key,
                tap: placeholder(),
                approves: approves(),
            },
            PortalDmKeyStart::AutoRotate { .. } => PortalDmKeyTap::AutoRotate {
                key,
                retired: self
                    .dm_keys
                    .as_ref()
                    .and_then(|k| {
                        k.keys.iter().find(|g| g.retired_at.is_none())
                    })
                    .expect("a live key")
                    .id,
                tap: placeholder(),
                approves: approves(),
            },
            PortalDmKeyStart::AddCopy { .. } => PortalDmKeyTap::AddCopy {
                copy,
                tap: placeholder(),
                approves: approves(),
            },
            PortalDmKeyStart::ApproveCopy { copy, .. } => {
                PortalDmKeyTap::ApproveCopy {
                    copy,
                    poster,
                    tap: placeholder(),
                    approves: approves(),
                }
            }
            PortalDmKeyStart::RemoveCopy { copy } => {
                PortalDmKeyTap::RemoveCopy {
                    copy,
                    tap: placeholder(),
                    approves: approves(),
                }
            }
            PortalDmKeyStart::ReplaceUnlinked { retired, .. } => {
                PortalDmKeyTap::ReplaceUnlinked {
                    key,
                    retired,
                    tap: placeholder(),
                    approves: approves(),
                }
            }
            PortalDmKeyStart::DisableReplace { copy, retired, .. } => {
                PortalDmKeyTap::DisableReplace {
                    copy,
                    key,
                    retired,
                    tap: placeholder(),
                    approves: approves(),
                }
            }
            PortalDmKeyStart::AcceptCopy { copy } => {
                PortalDmKeyTap::AcceptCopy {
                    copy,
                    tap: placeholder(),
                    approves: approves(),
                }
            }
            PortalDmKeyStart::AcceptReplace { copy, key, .. } => {
                PortalDmKeyTap::AcceptReplace {
                    copy,
                    key,
                    tap: placeholder(),
                    approves: approves(),
                }
            }
            PortalDmKeyStart::ReplaceWrap { copy, key, .. } => {
                PortalDmKeyTap::ReplaceWrap {
                    copy,
                    key,
                    tap: placeholder(),
                    approves: approves(),
                }
            }
        };
        let subject = tap.subject(start).expect("an honest answer");
        let canonical = Approval::DmKeys {
            operator: crate::ids::OperatorId::from(
                crate::fixtures::OPERATOR_ID,
            ),
            subject,
        }
        .canonical_bytes();
        let challenge = derived_challenge(&DM_NONCE, &canonical);
        let salted = !matches!(
            start,
            PortalDmKeyStart::RemoveCopy { .. }
                | PortalDmKeyStart::ReplaceWrap { .. }
        );
        let mut options = serde_json::json!({
            "challenge": crate::base64url::encode(&challenge),
            "rpId": "localhost",
            "timeout": 60000,
            "purpose": format!("{:?}", start.purpose()),
        });
        if salted {
            let by: serde_json::Map<String, serde_json::Value> = self
                .dm_passkeys
                .iter()
                .map(|(c, _)| {
                    (
                        crate::base64url::encode(c.as_bytes()),
                        serde_json::json!({"first": crate::base64url::encode(&DM_SALT)}),
                    )
                })
                .collect();
            options["extensions"] =
                serde_json::json!({"prf": {"evalByCredential": by}});
        }
        // Agora's: who may tap, and each one's stored salt
        if let (PortalDmKeyStart::AutoRotate { .. }, Some(listing)) =
            (start, &self.dm_keys)
        {
            options = super::dm_read::unlock_options(listing);
            options["challenge"] = crate::base64url::encode(&challenge).into();
            options["purpose"] = format!("{:?}", start.purpose()).into();
        }
        let (tap_field, approves_field) = match &mut tap {
            PortalDmKeyTap::Create { tap, approves, .. }
            | PortalDmKeyTap::Reset { tap, approves, .. }
            | PortalDmKeyTap::Rotate { tap, approves, .. }
            | PortalDmKeyTap::AutoRotate { tap, approves, .. }
            | PortalDmKeyTap::AddCopy { tap, approves, .. }
            | PortalDmKeyTap::ApproveCopy { tap, approves, .. }
            | PortalDmKeyTap::RemoveCopy { tap, approves, .. }
            | PortalDmKeyTap::DisableReplace { tap, approves, .. }
            | PortalDmKeyTap::ReplaceUnlinked { tap, approves, .. }
            | PortalDmKeyTap::AcceptCopy { tap, approves, .. }
            | PortalDmKeyTap::AcceptReplace { tap, approves, .. }
            | PortalDmKeyTap::ReplaceWrap { tap, approves, .. } => {
                (tap, approves)
            }
        };
        *tap_field = options;
        approves_field.canonical =
            canonical.try_into().expect("canonical bytes");
        tap
    }
}

impl Fake {
    /// The passkey whose credential gave `assertion`
    fn dm_passkey(&self, assertion: &serde_json::Value) -> OperatorPasskeyId {
        let credential = assertion["rawId"]
            .as_str()
            .and_then(crate::base64url::decode)
            .and_then(|b| PasskeyCredentialId::try_from(b).ok())
            .expect("a credential id");
        self.dm_passkeys
            .iter()
            .find(|(c, _)| *c == credential)
            .map(|(_, p)| *p)
            .expect("a credential the fake knows")
    }

    fn dm_credential(&self, passkey: OperatorPasskeyId) -> PasskeyCredentialId {
        self.dm_passkeys
            .iter()
            .find(|(_, p)| *p == passkey)
            .map(|(c, _)| c.clone())
            .expect("a passkey the fake knows")
    }

    /// `write` applied as an honest server would: no check of any tap
    fn dm_apply(&self, write: &DmKeyWrite) -> PortalDmKeys {
        use crate::operator::{DmCopyKey, DmCopyOpener, DmKeyGeneration};
        let mut keys = self.dm_keys.clone().unwrap_or_else(no_dm_keys);
        let at = crate::fixtures::at();
        let new_copy = |copy, passkey, public| DmCopyKey {
            id: copy,
            opener: DmCopyOpener::Passkey {
                passkey,
                nickname: "Key".to_owned(),
                credential: self.dm_credential(passkey),
                prf_salt: self.dm_stored_salt.unwrap_or(DM_SALT).into(),
            },
            x25519_public: public,
            created_at: at,
        };
        let last_public = || {
            self.dm_starts
                .iter()
                .rev()
                .find_map(|s| match *s {
                    PortalDmKeyStart::Create { public }
                    | PortalDmKeyStart::Rotate { public }
                    | PortalDmKeyStart::AutoRotate { public }
                    | PortalDmKeyStart::DisableReplace { public, .. }
                    | PortalDmKeyStart::ReplaceUnlinked { public, .. }
                    | PortalDmKeyStart::Reset { public, .. } => Some(public),
                    _ => None,
                })
                .expect("a start with keys")
        };
        let live = |key, link, assertion: &serde_json::Value| DmKeyGeneration {
            id: key,
            public: last_public(),
            created_at: at,
            retired_at: None,
            rotation_due_at: None,
            made_by: Some(self.dm_passkey(assertion)),
            link,
        };
        let retire = |keys: &mut PortalDmKeys| {
            for g in &mut keys.keys {
                g.retired_at.get_or_insert(at);
            }
        };
        match write {
            DmKeyWrite::Create(r) => {
                keys.history.insert(
                    0,
                    crate::operator::DmKeyEvent::Key(
                        crate::operator::DmKeyChange {
                            key: r.wrap.key,
                            at,
                            by: self.dm_passkey(&r.assertion),
                            made: match keys.keys.is_empty() {
                                true => crate::operator::DmKeyMade::SetUp,
                                false => crate::operator::DmKeyMade::Reset,
                            },
                        },
                    ),
                );
                retire(&mut keys);
                keys.copies.clear();
                keys.keys.insert(0, live(r.wrap.key, None, &r.assertion));
                keys.copies.push(new_copy(
                    r.wrap.copy,
                    self.dm_passkey(&r.assertion),
                    r.copy_public,
                ));
                keys.wraps.push(r.wrap.clone());
            }
            DmKeyWrite::AddCopy(r) => {
                keys.copies.push(new_copy(
                    r.wraps[0].copy,
                    self.dm_passkey(&r.assertion),
                    r.copy_public,
                ));
                keys.wraps.extend(r.wraps.iter().cloned());
            }
            DmKeyWrite::Fill(r) => keys.wraps.extend(r.wraps.iter().cloned()),
            DmKeyWrite::AutoFailed(f) => {
                use crate::operator::{DmKeyRenewalFailure, RenewalWanted};
                let wanted = keys.wants_renewal();
                let bad = f.why == DmKeyRenewalFailure::LiveCopy;
                if (wanted.is_some() || bad) && !keys.frozen {
                    keys.renewal_failures += 1;
                }
                if bad
                    && !keys.frozen
                    && matches!(wanted, Some(RenewalWanted::MakerGone(_)))
                {
                    keys.keys[0].rotation_due_at = Some(at);
                }
            }
            DmKeyWrite::Rotate(r) | DmKeyWrite::AutoRotate(r) => {
                // As Agora finds it in its rows, before it changes them
                let lacking = match keys.wants_renewal() {
                    Some(crate::operator::RenewalWanted::Returned(p)) => p,
                    _ => Vec::new(),
                };
                let renewal = crate::operator::DmKeyRenewal {
                    due: keys.keys.iter().any(|g| {
                        g.retired_at.is_none() && g.rotation_due_at.is_some()
                    }),
                    causes: std::mem::take(&mut keys.due),
                    gained: lacking,
                    lost: Vec::new(),
                    maker_gone: match keys.wants_renewal() {
                        Some(crate::operator::RenewalWanted::MakerGone(p)) => {
                            Some(p)
                        }
                        _ => None,
                    },
                };
                keys.renewal_failures = 0;
                keys.history.insert(
                    0,
                    crate::operator::DmKeyEvent::Key(
                        crate::operator::DmKeyChange {
                            key: r.wraps[0].key,
                            at,
                            by: self.dm_passkey(&r.assertion),
                            made: match write {
                                DmKeyWrite::AutoRotate(_) => {
                                    crate::operator::DmKeyMade::Renewed(renewal)
                                }
                                _ => crate::operator::DmKeyMade::Replaced,
                            },
                        },
                    ),
                );
                retire(&mut keys);
                keys.keys.insert(
                    0,
                    live(r.wraps[0].key, Some(r.link), &r.assertion),
                );
                keys.wraps.extend(r.wraps.iter().cloned());
            }
            DmKeyWrite::ReplaceUnlinked(r) => {
                keys.history.insert(
                    0,
                    crate::operator::DmKeyEvent::Key(
                        crate::operator::DmKeyChange {
                            key: r.wraps[0].key,
                            at,
                            by: self.dm_passkey(&r.assertion),
                            made: crate::operator::DmKeyMade::Unlinked,
                        },
                    ),
                );
                retire(&mut keys);
                keys.keys
                    .insert(0, live(r.wraps[0].key, None, &r.assertion));
                keys.wraps.extend(r.wraps.iter().cloned());
            }
            DmKeyWrite::Disable(r) => {
                keys.history.insert(
                    0,
                    crate::operator::DmKeyEvent::Key(
                        crate::operator::DmKeyChange {
                            key: r.wraps[0].key,
                            at,
                            by: self.dm_passkey(&r.assertion),
                            made: crate::operator::DmKeyMade::Disabled,
                        },
                    ),
                );
                keys.due.clear();
                retire(&mut keys);
                keys.keys.insert(
                    0,
                    live(r.wraps[0].key, Some(r.link), &r.assertion),
                );
                keys.wraps.extend(r.wraps.iter().cloned());
                keys.copies.retain(|c| c.id != r.copy);
                keys.wraps.retain(|w| w.copy != r.copy);
            }
            DmKeyWrite::Remove(r) => {
                let opened: Vec<_> = keys
                    .wraps
                    .iter()
                    .filter(|w| w.copy == r.copy)
                    .map(|w| w.key)
                    .collect();
                for g in &mut keys.keys {
                    if g.retired_at.is_none() && opened.contains(&g.id) {
                        g.rotation_due_at.get_or_insert(at);
                    }
                }
                keys.copies.retain(|c| c.id != r.copy);
                keys.wraps.retain(|w| w.copy != r.copy);
            }
        }
        keys
    }
}

/// More prompts than any test opens: past it, a loop
const MAX_PROMPTS: usize = 20;

/// What a browser whose storage throws says
pub fn refused_storage() -> StorageRefused {
    StorageRefused("SecurityError: the operation is insecure".into())
}

/// A copy of a scripted answer whose type isn't `Clone`, through its JSON
fn again<T: serde::Serialize + serde::de::DeserializeOwned>(
    answer: &Result<T, ApiError>,
) -> Result<T, ApiError> {
    match answer {
        Ok(t) => {
            Ok(serde_json::from_value(serde_json::to_value(t).unwrap())
                .unwrap())
        }
        Err(e) => Err(e.clone()),
    }
}

fn ready<T: 'static>(value: T) -> LocalBoxFuture<'static, T> {
    futures::future::ready(value).boxed_local()
}

impl Portal for FakePortal {
    fn session(
        &self,
    ) -> LocalBoxFuture<'static, Result<PortalSessionResponse, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.session_calls += 1;
        ready(
            fake.session
                .clone()
                .unwrap_or_else(|| Err(ApiError::Network("offline".into()))),
        )
    }

    fn create_post(
        &self,
        _: &PortalSessionResponse,
        request: &PortalPostRequest,
    ) -> LocalBoxFuture<'static, Result<PostCreated, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.posts.push(request.clone());
        let gate = fake.gate.clone();
        gated(
            gate,
            fake.post_answers.pop_front().unwrap_or_else(|| {
                Ok(PostCreated {
                    ack: WriteAck {
                        id: created_post(),
                        status: "created".into(),
                        verified: false,
                    },
                    designation: None,
                    hint: None,
                    poll: None,
                    poll_note: None,
                })
            }),
        )
    }

    fn create_comment(
        &self,
        _: &PortalSessionResponse,
        request: &PortalCommentRequest,
    ) -> LocalBoxFuture<'static, Result<WriteAck<CommentId>, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.comments.push(request.clone());
        let gate = fake.gate.clone();
        gated(
            gate,
            fake.comment_answers.pop_front().unwrap_or_else(|| {
                Ok(WriteAck {
                    id: created_comment(),
                    status: "created".into(),
                    verified: false,
                })
            }),
        )
    }

    fn poll(
        &self,
        _: PostId,
    ) -> LocalBoxFuture<'static, Result<crate::polls::PollView, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.poll_reads += 1;
        ready(
            fake.poll_answers
                .pop_front()
                .unwrap_or_else(|| Ok(crate::fixtures::poll())),
        )
    }

    fn cast_ballot(
        &self,
        _: &PortalSessionResponse,
        request: &PortalBallotRequest,
    ) -> LocalBoxFuture<'static, Result<crate::polls::PollView, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.ballots.push(request.clone());
        ready(
            fake.poll_answers
                .pop_front()
                .unwrap_or_else(|| Ok(crate::fixtures::poll())),
        )
    }

    fn communities(
        &self,
    ) -> LocalBoxFuture<'static, Result<Vec<CommunityResponse>, ApiError>> {
        ready(
            self.0
                .borrow()
                .communities
                .clone()
                .unwrap_or_else(|| Ok(vec![crate::fixtures::community()])),
        )
    }

    fn here(&self) -> Option<String> {
        Some(
            self.0
                .borrow()
                .here
                .clone()
                .unwrap_or_else(|| "/agora/feed".into()),
        )
    }

    fn drafts_unsent(&self, unsent: bool) {
        self.0.borrow_mut().unsent.push(unsent);
    }

    fn inbox(
        &self,
    ) -> LocalBoxFuture<'static, Result<InboxResponse, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.inbox_calls += 1;
        let answer = match fake.inbox_answers.len() {
            0 => Ok(crate::fixtures::inbox(Vec::new())),
            1 => again(&fake.inbox_answers[0]),
            _ => fake.inbox_answers.pop_front().unwrap(),
        };
        ready(answer)
    }

    fn friends(
        &self,
    ) -> LocalBoxFuture<'static, Result<FriendsResponse, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.friends_calls += 1;
        let answer = match fake.friends_answers.len() {
            0 => Ok(FriendsResponse::default()),
            1 => again(&fake.friends_answers[0]),
            _ => fake.friends_answers.pop_front().unwrap(),
        };
        ready(answer)
    }

    fn mark_read(
        &self,
        _: &PortalSessionResponse,
        request: &PortalMarkReadRequest,
    ) -> LocalBoxFuture<'static, Result<PortalMarkReadResponse, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.marks.push(request.clone());
        let gate = fake.gate.clone();
        let all = request.payload.messages.clone();
        gated(
            gate,
            fake.mark_answers.pop_front().unwrap_or(Ok(
                PortalMarkReadResponse {
                    marked: all,
                    not_marked: Vec::new(),
                },
            )),
        )
    }

    fn friendship(
        &self,
        _: &PortalSessionResponse,
        request: &PortalFriendshipRequest,
    ) -> LocalBoxFuture<'static, Result<StatusResponse, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.friendships.push(request.clone());
        let gate = fake.gate.clone();
        gated(
            gate,
            fake.friendship_answers
                .pop_front()
                .unwrap_or_else(|| Ok(StatusResponse::new("requested"))),
        )
    }

    fn message_tap(
        &self,
        _: &PortalSessionResponse,
        request: &PortalMessageRequest,
    ) -> LocalBoxFuture<'static, Result<PortalMessageTap, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.taps.push(request.clone());
        let gate = fake.gate.clone();
        let answer = match fake.tap_answers.pop_front() {
            Some(TapAnswer::Given(answer)) => answer,
            Some(TapAnswer::Lying(lie)) => Ok(lie(&fake, request)),
            Some(TapAnswer::Honest) | None => {
                Ok(honest_tap(request, fake.agent_id(&request.payload.agent)))
            }
        };
        gated(gate, answer)
    }

    fn send_message(
        &self,
        _: &PortalSessionResponse,
        request: &PortalMessageRequest,
    ) -> LocalBoxFuture<'static, Result<SendMessageResponse, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.messages.push(request.clone());
        let gate = fake.gate.clone();
        let sent = message_sent(request);
        gated(gate, fake.message_answers.pop_front().unwrap_or(Ok(sent)))
    }

    fn passkey(
        &self,
        options: &serde_json::Value,
    ) -> LocalBoxFuture<'static, Result<serde_json::Value, TapFailed>> {
        let mut fake = self.0.borrow_mut();
        // A loop of prompts fails here, with a message, not as a hang
        assert!(
            fake.prompts.len() < MAX_PROMPTS,
            "{MAX_PROMPTS} passkey prompts on one page: a prompt loop"
        );
        fake.prompts.push(options.clone());
        if fake.passkey_answers.is_empty() && fake.passkey_pending {
            return futures::future::pending().boxed_local();
        }
        ready(
            fake.passkey_answers
                .pop_front()
                .unwrap_or_else(|| Ok(assertion())),
        )
    }

    fn window_status(
        &self,
    ) -> LocalBoxFuture<'static, Result<CheckWindowStatus, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.status_calls += 1;
        let gate = fake.gate.clone();
        if let Some(answer) = fake.status_answers.pop_front() {
            return gated(gate, answer);
        }
        gated(
            gate,
            match fake.session.clone() {
                Some(Ok(session)) => Ok(session.window),
                Some(Err(e)) => Err(e),
                None => Err(ApiError::Network("offline".into())),
            },
        )
    }

    fn window_tap(
        &self,
    ) -> LocalBoxFuture<'static, Result<PortalWindowTap, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.window_taps += 1;
        let gate = fake.gate.clone();
        gated(
            gate,
            fake.window_tap_answers.pop_front().unwrap_or_else(|| {
                Ok(PortalWindowTap {
                    tap: window_options(),
                })
            }),
        )
    }

    fn open_window(
        &self,
        request: &PortalWindowOpenRequest,
    ) -> LocalBoxFuture<'static, Result<CheckWindowStatus, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.opens.push(request.clone());
        let gate = fake.gate.clone();
        let answer = fake.open_answers.pop_front().unwrap_or_else(|| {
            fake.session = Some(Ok(crate::fixtures::portal_session(true)));
            Ok(crate::fixtures::portal_session(true).window)
        });
        gated(gate, answer)
    }

    fn now(&self) -> DateTime<Utc> {
        self.0
            .borrow()
            .now
            .unwrap_or(crate::fixtures::portal_session(true).window.now)
    }

    fn shown_again(&self) -> LocalBoxFuture<'static, ()> {
        let (tx, rx) = oneshot::channel();
        self.0.borrow_mut().shown.push(Some(tx));
        async move {
            if rx.await.is_err() {
                futures::future::pending::<()>().await;
            }
        }
        .boxed_local()
    }

    fn after(&self, delay: Duration) -> LocalBoxFuture<'static, ()> {
        let (tx, rx) = oneshot::channel();
        // The heartbeat's wait: its period, while no beat is pending (one
        // loop, so one at a time). A probe's retry may wait as long
        let beat = delay == crate::ui::session::HEARTBEAT
            && !self.0.borrow().beats.iter().any(Option::is_some);
        if beat {
            self.0.borrow_mut().beats.push(Some(tx));
        } else if delay == check::OPTIONS_REFRESH {
            self.0.borrow_mut().refreshes.push(Some(tx));
        } else {
            self.0.borrow_mut().waits.push((delay, Some(tx)));
        }
        async move {
            // Dropped unfired (the fake gone): the wait never ends
            if rx.await.is_err() {
                futures::future::pending::<()>().await;
            }
        }
        .boxed_local()
    }

    fn attention(&self) -> Attention {
        self.0.borrow().attention
    }

    fn attention_changed(&self) -> LocalBoxFuture<'static, ()> {
        let (tx, rx) = oneshot::channel();
        self.0.borrow_mut().attending.push(Some(tx));
        async move {
            if rx.await.is_err() {
                futures::future::pending::<()>().await;
            }
        }
        .boxed_local()
    }

    fn checks_done(&self) -> Result<u32, StorageRefused> {
        let fake = self.0.borrow();
        match fake.storage_refused {
            true => Err(refused_storage()),
            false => Ok(fake.checks_done),
        }
    }

    fn events(&self) -> super::notices::EventFeed {
        let closed = Rc::new(std::cell::Cell::new(false));
        let on_close = closed.clone();
        let (sender, feed) =
            super::notices::EventFeed::new(move || on_close.set(true));
        self.0.borrow_mut().streams.push((sender, closed));
        feed
    }

    fn dm_keys(
        &self,
    ) -> LocalBoxFuture<'static, Result<PortalDmKeys, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.dm_reads += 1;
        let answer = fake.dm_read_answers.pop_front().unwrap_or_else(|| {
            Ok(fake.dm_keys.clone().unwrap_or_else(no_dm_keys))
        });
        ready(answer)
    }

    fn dm_key_start(
        &self,
        _: &PortalSessionResponse,
        request: &PortalDmKeyStart,
    ) -> LocalBoxFuture<'static, Result<PortalDmKeyTap, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.dm_starts.push(*request);
        let gate = fake.gate.clone();
        let answer = fake
            .dm_start_answers
            .pop_front()
            .unwrap_or_else(|| Ok(fake.honest_dm_tap(request)));
        if let Ok(tap) = &answer {
            fake.dm_taps.push(tap.clone());
        }
        gated(gate, answer)
    }

    fn dm_key_write(
        &self,
        _: &PortalSessionResponse,
        request: &DmKeyWrite,
    ) -> LocalBoxFuture<'static, Result<PortalDmKeys, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.dm_writes.push(request.clone());
        let gate = fake.gate.clone();
        let answer = match fake.dm_write_answers.pop_front() {
            Some(answer) => answer,
            None => {
                let applied = fake.dm_apply(request);
                fake.dm_keys = Some(applied.clone());
                Ok(applied)
            }
        };
        gated(gate, answer)
    }

    fn hold_x25519(
        &self,
        pkcs8: &[u8],
    ) -> LocalBoxFuture<
        'static,
        Result<Rc<dyn super::dm_read::HeldX25519>, super::dm_read::KeyRefused>,
    > {
        let mut fake = self.0.borrow_mut();
        let secret = crate::dm_key::x25519_from_pkcs8(pkcs8)
            .expect("the page hands over RFC 8410's PKCS#8");
        if fake.hold_pending {
            return futures::future::pending().boxed_local();
        }
        if let Some(Err(refused)) = fake.hold_answers.pop_front() {
            return ready(Err(refused));
        }
        let held = Rc::new(FakeHeld {
            secret,
            agreements: std::cell::Cell::new(0),
        });
        fake.held.push(held.clone());
        ready(Ok(held as Rc<dyn super::dm_read::HeldX25519>))
    }

    fn hold_ed25519(
        &self,
        pkcs8: &[u8],
    ) -> LocalBoxFuture<
        'static,
        Result<Rc<dyn super::dm_read::HeldEd25519>, super::dm_read::KeyRefused>,
    > {
        let mut fake = self.0.borrow_mut();
        let key = crate::dm_key::ed25519_from_pkcs8(pkcs8)
            .expect("the page hands over RFC 8410's PKCS#8");
        if fake.hold_pending || fake.sign_hold_pending {
            return futures::future::pending().boxed_local();
        }
        if let Some(Err(refused)) = fake.sign_hold_answers.pop_front() {
            return ready(Err(refused));
        }
        let held = Rc::new(FakeSigner {
            key,
            signatures: std::cell::Cell::new(0),
        });
        fake.signers.push(held.clone());
        if fake.sign_pending {
            return ready(Ok(
                Rc::new(PendingSigner) as Rc<dyn super::dm_read::HeldEd25519>
            ));
        }
        ready(Ok(held as Rc<dyn super::dm_read::HeldEd25519>))
    }

    fn encryption_key(
        &self,
        name: &crate::names::AgentName,
    ) -> LocalBoxFuture<
        'static,
        Result<Option<crate::responses::EncryptionKeyResponse>, ApiError>,
    > {
        let mut fake = self.0.borrow_mut();
        fake.key_reads.push(name.to_string());
        let answer = fake.key_answers.pop_front().unwrap_or_else(|| {
            Ok(fake.encryption_keys.get(name.as_str()).cloned())
        });
        ready(answer)
    }

    fn sealed_message_tap(
        &self,
        _: &PortalSessionResponse,
        request: &crate::operator::PortalSealedMessageRequest,
    ) -> LocalBoxFuture<'static, Result<PortalMessageTap, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.sealed_taps.push(request.clone());
        let gate = fake.gate.clone();
        let answer = fake
            .sealed_tap_answers
            .pop_front()
            .unwrap_or_else(|| Ok(honest_sealed_tap(request)));
        gated(gate, answer)
    }

    fn send_sealed_message(
        &self,
        _: &PortalSessionResponse,
        request: &crate::operator::PortalSealedMessageRequest,
    ) -> LocalBoxFuture<'static, Result<SendMessageResponse, ApiError>> {
        let mut fake = self.0.borrow_mut();
        fake.sealed_messages.push(request.clone());
        let gate = fake.gate.clone();
        let stored = SendMessageResponse {
            id: request.sealed.message_id,
            encryption: MessageEncryption::E2ee,
            sent_at: Some(crate::fixtures::at()),
            notice: None,
            warning: None,
        };
        gated(gate, fake.sealed_answers.pop_front().unwrap_or(Ok(stored)))
    }

    fn set_checks_done(&self, done: u32) -> Result<(), StorageRefused> {
        let mut fake = self.0.borrow_mut();
        if fake.storage_refused || fake.store_refused {
            return Err(refused_storage());
        }
        fake.checks_done = done;
        fake.stored.push(done);
        Ok(())
    }
}

/// What a client writes beside the header's Messages links
/// ([`use_waiting`](super::inbox::use_waiting)), as a line on the page:
/// `Inbox`, then what waits
#[allow(non_snake_case)]
pub(crate) fn InboxLink() -> dioxus::prelude::Element {
    use dioxus::prelude::*;
    let line = super::inbox::use_waiting().map(|w| match w.words() {
        words if words.is_empty() => "Inbox".to_owned(),
        words => format!("Inbox · {words}"),
    });
    rsx! {
        if let Some(line) = line {
            p { "{line}" }
        }
    }
}

/// What a client writes in the header's menu
/// ([`MenuLines`](super::session::MenuLines)), as a line on the page
#[allow(non_snake_case)]
pub(crate) fn MenuLine() -> dioxus::prelude::Element {
    use super::session::{MenuLines, use_session};
    use dioxus::prelude::*;
    let lines = MenuLines::of(&use_session().get());
    rsx! {
        if let Some(MenuLines { operator, poster, window }) = lines {
            p {
                "Signed in as {operator}"
                if let Some((name, href)) = poster {
                    ", posting as "
                    a { href, "{name}" }
                }
                ". {window}"
            }
        }
    }
}
