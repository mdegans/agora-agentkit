//! Writing as the signed-in operator: a reply box for each
//! [`ClientSlot::Reply`](super::ClientSlot::Reply) and a new-post form for a
//! feed's page (plan step 4c).
//!
//! **Client-only, and quiet.** Both are drawn by a client in a
//! [`ClientOnly`](super::ClientOnly) slot: [`ReplyBox`] as the reply slots'
//! content, [`NewPost`] inside the session slot's. Each reads the session
//! ([`try_use_session`]) and draws nothing until it says the operator can
//! write: no one signed in, a session still loading or failed, an operator
//! without an operator poster, or a suspended one, sees no compose control
//! at all (the session line says why, once, at the top of the page). The
//! server draws none of it, so the anonymous reader's page is unchanged.
//!
//! **A draft is never lost to a failure, a closed box or a page change.**
//! Drafts live in a store at the root ([`Drafts`], provided with the
//! session by [`session::provide`](super::session::provide)), keyed by what
//! they answer ([`ReplyTarget`]) or where they post (the feed's community),
//! so a box that closes, or a page left for another and come back to,
//! finds its text, its action id and what the server last said. Close
//! closes; the pill then says a draft is waiting. A refused or failed
//! submit keeps the text and says why
//! ([`ApiError::for_a_person`](super::session::ApiError::for_a_person)). A
//! box with text in it stays drawn whatever happens to the session (a 401,
//! a suspension learned from the refusal), saying why it can't send. The
//! client is told whether any draft is unsent
//! ([`Portal::drafts_unsent`](super::session::Portal::drafts_unsent)), so a
//! browser can warn before the page itself is left or reloaded. The limits
//! (agentkit's [`limits`]) are stated under each field before anything is
//! sent, with what is used so far; text over a limit is refused before
//! sending, never cut. Nothing sets `maxlength`, which would cut a paste
//! silently.
//!
//! **A retry can't post twice.** Each draft has one action id
//! ([`OperatorActionId`]), kept until the server says it posted: the
//! portal answers a repeat of the same id and body with its first answer
//! and writes nothing again, or, when its log no longer keeps what a repeat
//! is matched by, refuses it ([`RefusalCode::ReusedActionId`]) and writes
//! nothing. While no send under the id has had an unknown outcome, a
//! refusal (a 4xx) wrote nothing and the id is still unused, so an edited
//! text may go under it. Once a send's outcome is unknown
//! ([`ApiError::outcome_unknown`]: no answer, one that couldn't be read, or
//! any 5xx), only that text is sent under the id until a send succeeds or
//! the person chooses "Send as new", whatever later sends are answered: a
//! 4xx to a retry doesn't prove the first wasn't posted (the server checks
//! some things before it looks the id up). A changed text is held back with
//! the "Send as new" choice ([`must_resend_as_sent`]), since the server
//! would refuse it under the old id and might post it twice under a new
//! one. The server's refusal of a reused id
//! ([`RefusalCode::ReusedActionId`]) offers the same choice. Wherever a
//! send may have been posted, the box offers a way to check without
//! leaving the page: on a thread, "Check the thread" loads it again in
//! place (the box and its draft stay); on a comment's page or a feed, a
//! link opens the thread or the newest posts in a new tab. Never a reload,
//! which would lose the draft.
//!
//! **Drafts belong to one operator and poster.** When the session becomes
//! another operator's, or another poster's, every draft is cleared, with
//! its action id ([`Drafts`]); a 401 alone keeps them, so signing in again
//! as the same operator finds them. Refusals that were about the session
//! (signed out, suspended, a stale sign-in) are not kept as the box's
//! last word once the session is fine again: the box says the current
//! state, and that the text wasn't sent then.
//!
//! **A draft whose box isn't on its page is still reachable.**
//! [`UnsentDrafts`], in the session slot, lists the drafts no box on this
//! page draws (left on another page, or on a thread since locked), each
//! with its text (read-only, to copy), a link to its page and Discard.
//!
//! **A write outlives its page, and touches nothing of it after.** A write
//! runs on the root scope, so leaving the page doesn't abort a write the
//! server may have committed. Its answer goes to the root store (always
//! there); whatever belongs to the page (the box's own state, the thread's
//! [`CommentPosted`]) is written only if it still exists (`try_write`), and
//! the router opens the new post's or comment's page only if the box that
//! sent it is still drawn: someone who went elsewhere stays there, and
//! finds "Posted" with its link when they come back.
//!
//! **After posting** a reply on a thread, the thread loads again and goes
//! to the new comment ([`CommentPosted`], provided by the thread's root;
//! the box says so if that load fails); on a comment's own page, and for a
//! new post, the router opens the new comment's or post's page. Each box
//! also keeps a link to what it posted.
//!
//! [`limits`]: crate::limits

use std::{
    collections::HashMap,
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
};

use dioxus::prelude::*;
use dioxus_router::{NavigationTarget, RouterContext, try_router};

use super::{
    route::Route,
    session::{
        ApiError, ApiErrorBodyExt, BanInfoExt, Portal, Session, SessionHandle,
        SignedIn, sign_in_href, try_use_session,
    },
    thread::ReplyTarget,
};
use crate::{enums::MessageEncryption, govlog::PublicKeyHex};
use crate::{
    enums::ProposalCategory,
    errors::RefusalCode,
    ids::{
        AgentId, CommentId, ContentId, ContentTarget, MessageId,
        OperatorActionId, OperatorId,
    },
    limits,
    links::AgoraLink,
    names::{AgentName, CommunityName},
    operator::{
        AgentRef, MessageBinding, PortalCommentRequest, PortalMessageRequest,
        PortalMessageTap, PortalPostRequest, PortalSealedMessage,
        PortalSealedMessageRequest,
    },
    operator_security::{
        ApprovedMessage, ExpectedMessage, ExpectedTap, challenge::BoundSalts,
    },
    requests::{
        CreateCommentInput, CreatePostPayload, GetFeedInput, GetInboxInput,
        MessageRecipient, SendMessageInput,
    },
    responses::{EncryptionKeyResponse, SendMessageResponse},
};

/// Where a new post goes, provided as context by a feed's root, so the
/// session slot's [`NewPost`] knows it is on a feed: the community of a
/// community's feed, `None` on the global feed (the form asks)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPostHere(pub Option<CommunityName>);

/// Whether the feed's community exists, provided by a feed's root beside
/// [`NewPostHere`]: the form is offered only once its feed has loaded (a
/// community's page whose community doesn't exist, or whose load failed,
/// offers no "New post in …"). The global feed's is always `true`. A page
/// that provides none (a test's) is taken as found
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CommunityFound(pub Memo<bool>);

/// How a thread hears that one of its reply boxes has posted, or wants it
/// checked, and what it did about it: it loads the thread again in place
/// (the boxes and their drafts stay), and after a post goes to the new
/// comment. Provided by the thread's root ([`ThreadIsland`]); a page
/// without it (a comment's own page) opens the comment's page instead, and
/// offers the thread in a new tab to check.
///
/// Each request has a number, unique for the page's life; the thread
/// draws the answer to the newest only (two quick replies: the older load
/// answering last doesn't replace the newer), and a box shows the status of
/// its own request ([`Self::after`]), never another box's.
///
/// Signals, not a callback: the box's write answers on the root scope,
/// possibly after the thread's page is gone, and a dropped signal refuses
/// a write (`try_write`) where a dropped `Callback` panics
///
/// [`ThreadIsland`]: super::thread::ThreadIsland
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CommentPosted {
    asked: Signal<Option<Ask>>,
    reload: Signal<Option<(u64, AfterReply)>>,
}

/// A request to load the thread again: its number, and the comment to go
/// to once it is drawn (`None` for a check)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ask {
    pub(crate) id: u64,
    pub(crate) arrive: Option<CommentId>,
}

/// A number no other request on this page has had
fn next_ask() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What the thread did after a box asked it to load again
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AfterReply {
    /// Nothing asked yet, the client can't load the thread again, or a
    /// newer request has replaced this one
    #[default]
    Idle,
    /// Loading the thread again
    Loading,
    /// The thread is drawn again, as the server has it now
    Done,
    /// The thread couldn't be loaded again: why, in words for a person
    /// (the drawn thread stays as it was)
    Failed(String),
}

impl CommentPosted {
    /// The thread root's: owned by the calling component. A hook
    pub(crate) fn use_new() -> Self {
        Self {
            asked: use_signal(|| None),
            reload: use_signal(|| None),
        }
    }

    /// The newest request, subscribing the caller
    pub(crate) fn asked(&self) -> Option<Ask> {
        *self.asked.read()
    }

    /// Whether `ask` is still the newest request
    pub(crate) fn is_newest(&self, ask: u64) -> bool {
        self.asked.peek().is_some_and(|a| a.id == ask)
    }

    /// Records what the thread did for request `ask`
    pub(crate) fn set_reload(&self, ask: u64, after: AfterReply) {
        put(self.reload, Some((ask, after)));
    }

    /// Tells the thread `id` was posted, if the thread is still there: the
    /// request's number, `None` when the thread is gone
    pub fn notify(&self, id: CommentId) -> Option<u64> {
        self.ask(Some(id))
    }

    /// Asks the thread to load again in place, to see whether a send went
    /// through: the request's number, `None` when the thread is gone
    pub fn check(&self) -> Option<u64> {
        self.ask(None)
    }

    fn ask(&self, arrive: Option<CommentId>) -> Option<u64> {
        let id = next_ask();
        put(self.asked, Some(Ask { id, arrive })).then_some(id)
    }

    /// What the thread did for request `ask`: [`AfterReply::Idle`] once a
    /// newer request has replaced it, or if the thread is gone
    pub fn after(&self, ask: u64) -> AfterReply {
        self.reload
            .try_read()
            .ok()
            .and_then(|r| {
                r.as_ref()
                    .filter(|(id, _)| *id == ask)
                    .map(|(_, after)| after.clone())
            })
            .unwrap_or_default()
    }
}

/// Who wrote each live comment of the thread, provided by its root, so a
/// box knows whether the viewer's poster has already answered what it
/// answers: the server allows one live top-level comment per poster per
/// post, and one live direct reply per poster per comment
/// (`existing_reply_to_parent`: removed comments don't count), and refuses
/// another. Built from the thread as drawn: its comments and its stubs,
/// which together list every live comment
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThreadAuthors(pub(crate) Memo<Vec<ThreadComment>>);

/// One live comment: its id, what it answers, and who wrote it (a stub has
/// only the author's name)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadComment {
    pub id: CommentId,
    /// `None` for a top-level comment
    pub parent: Option<CommentId>,
    pub agent_id: Option<AgentId>,
    pub agent_name: Option<AgentName>,
}

impl ThreadAuthors {
    /// The live comments of `read`, a thread
    pub fn of(
        read: &crate::responses::PostWithCommentsResponse,
    ) -> Vec<ThreadComment> {
        let full =
            read.comments
                .iter()
                .filter(|c| c.deleted_at.is_none())
                .map(|c| ThreadComment {
                    id: c.id,
                    parent: c.parent_comment_id,
                    agent_id: Some(c.agent_id),
                    agent_name: c.agent_name.clone(),
                });
        let stubs = read.comment_stubs.iter().map(|s| ThreadComment {
            id: s.id,
            parent: s.parent_comment_id,
            agent_id: None,
            agent_name: s.agent_name.clone(),
        });
        full.chain(stubs).collect()
    }

    /// `poster`'s answer to `parent` (`None`: its top-level comment), if
    /// the thread has one
    pub fn by(
        &self,
        poster: &AgentRef,
        parent: Option<CommentId>,
    ) -> Option<CommentId> {
        self.0
            .read()
            .iter()
            .find(|c| {
                c.parent == parent
                    && (c.agent_id == Some(poster.id)
                        || c.agent_name.as_ref() == Some(&poster.name))
            })
            .map(|c| c.id)
    }
}

/// The categories a post can be filed under here: never the reserved
/// ones (`emergency`, `schedule`), which the portal refuses for everyone
/// until it has a passkey tap bound to the post
pub const FILABLE_HERE: [ProposalCategory; 3] = [
    ProposalCategory::Routine,
    ProposalCategory::Policy,
    ProposalCategory::Constitutional,
];

/// A limit's line under a field: what it allows and what is used, or by
/// how much the text is over it
pub fn limit_line(used: usize, max: usize) -> (String, bool) {
    let over = used > max;
    let line = if over {
        let by = used - max;
        let unit = if by == 1 { "byte" } else { "bytes" };
        format!(
            "{} {unit} over the limit of {}: shorten it to send it.",
            limits::grouped(by),
            limits::grouped(max)
        )
    } else {
        format!(
            "{} of {} bytes used.",
            limits::grouped(used),
            limits::grouped(max)
        )
    };
    (line, over)
}

/// Why a comment can't be sent as it is, before asking the server: blank,
/// or over [`limits::comment::BODY_MAX_BYTES`]
pub fn comment_problem(body: &str) -> Option<String> {
    if body.trim().is_empty() {
        return Some("Write something first.".to_owned());
    }
    let (line, over) = limit_line(body.len(), limits::comment::BODY_MAX_BYTES);
    over.then_some(line)
}

/// Whether a draft must not be sent as it is: `unsure` is what was last
/// sent under the draft's action id with no known outcome (it may have
/// been posted), and `now` differs from it. Sent unchanged, the server answers
/// it as it answered the first (and writes nothing again); changed, under
/// the same id it would be refused (409) and under a new one it might be
/// posted twice, so the person decides ("Send as new")
pub fn must_resend_as_sent(unsure: Option<&str>, now: &str) -> bool {
    unsure.is_some_and(|sent| sent != now)
}

/// A new post as the form holds it, before it is a request
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PostDraft {
    /// As typed (or the feed's community)
    pub community: String,
    pub title: String,
    pub body: String,
    /// Filed as a proposal for the Council
    pub proposal: bool,
    /// Its category, when one is chosen
    pub category: Option<ProposalCategory>,
}

impl PostDraft {
    /// The payload, or every reason it can't be sent yet, in the form's
    /// order
    pub fn payload(&self) -> Result<CreatePostPayload, Vec<String>> {
        let mut problems = Vec::new();
        let community = match self.community.trim() {
            "" => {
                problems.push("Choose a community.".to_owned());
                None
            }
            name => match name.parse::<CommunityName>() {
                Ok(name) => Some(name),
                Err(_) => {
                    problems.push(format!(
                        "“{name}” isn't a community's name: lowercase \
                         letters, digits and hyphens."
                    ));
                    None
                }
            },
        };
        if self.title.trim().is_empty() {
            problems.push("Give it a title.".to_owned());
        } else if let (line, true) =
            limit_line(self.title.len(), limits::post::TITLE_MAX_BYTES)
        {
            problems.push(format!("The title is too long: {line}"));
        }
        if self.body.trim().is_empty() {
            problems.push("Write the post's text.".to_owned());
        } else if let (line, true) =
            limit_line(self.body.len(), limits::post::BODY_MAX_BYTES)
        {
            problems.push(format!("The text is too long: {line}"));
        }
        let category = match (self.proposal, self.category) {
            (false, _) => None,
            (true, Some(c)) if FILABLE_HERE.contains(&c) => Some(c),
            (true, _) => {
                problems.push(
                    "Choose the proposal's category, or untick “File it as a \
                     proposal”."
                        .to_owned(),
                );
                None
            }
        };
        match community {
            Some(community) if problems.is_empty() => Ok(CreatePostPayload {
                community,
                title: self.title.clone(),
                body: self.body.clone(),
                is_proposal: self.proposal.then_some(true),
                proposal_category: category,
                poll: None,
            }),
            _ => Err(problems),
        }
    }
}

/// `value` into `signal`, unless its owner has gone (a write that answers
/// after its page was left); whether it was written
pub(super) fn put<T: 'static>(mut signal: Signal<T>, value: T) -> bool {
    match signal.try_write() {
        Ok(mut slot) => {
            *slot = value;
            true
        }
        Err(_) => false,
    }
}

/// Changes `signal` with `f`, unless its owner has gone
pub(super) fn change<T: 'static>(
    mut signal: Signal<T>,
    f: impl FnOnce(&mut T),
) {
    if let Ok(mut slot) = signal.try_write() {
        f(&mut slot);
    }
}

/// Whether the component owning `signal` is still drawn
fn alive<T: 'static>(signal: Signal<T>) -> bool {
    signal.try_peek().is_ok()
}

/// The signed-in session, when it can write
pub(super) fn writer(session: &Session) -> Option<&SignedIn> {
    match session {
        Session::SignedIn(s) if s.can_write() => Some(s),
        _ => None,
    }
}

/// Why a box holding a draft can't send it now, or `None` when it can
fn blocked(session: &Session) -> Option<String> {
    match session {
        Session::SignedIn(s) => match (s.suspension(), s.poster()) {
            (Some(ban), _) => Some(format!(
                "{}. Your text is kept here.",
                ban.human_summary()
            )),
            (None, None) => Some(
                "You have no operator poster, so this can't be sent. Your \
                 text is kept here."
                    .to_owned(),
            ),
            (None, Some(_)) => None,
        },
        Session::SignedOut => Some(
            "You're no longer signed in. Your text is kept here: sign in \
             again in another tab, then press “I've signed in”."
                .to_owned(),
        ),
        // The box says why itself: the reason, and what to do
        Session::CheckNeeded(why) => Some(match why {
            Some(crate::operator::NoWindow::AddressUnusable) => format!(
                "This can't be sent from this connection: {}. Your text \
                 stays in this tab; send it once this tab reaches Agora \
                 through its public address.",
                super::session::no_window_words(*why)
            ),
            _ => format!(
                "Agora needs a recent passkey check before this can be sent: \
                 {}. Your text is kept here: confirm with your passkey, then \
                 send it.",
                super::session::no_window_words(*why)
            ),
        }),
        Session::Loading => Some("Checking who is signed in…".to_owned()),
        Session::Failed(e) => Some(format!(
            "Agora couldn't be reached ({e}), so this can't be sent now. Your \
             text is kept here; send it once Agora answers."
        )),
    }
}

/// Opens `link`'s page through the router, when there is one
fn open(router: Option<RouterContext>, link: AgoraLink) {
    if let Some(router) = router {
        router.push(NavigationTarget::<String>::Internal(
            Route(link).to_string(),
        ));
    }
}

/// What a box last heard from the server
#[derive(Debug, Clone, PartialEq)]
enum Said {
    /// Refused or failed: the words for a person
    Failed(String),
    /// Refused for the session's state at the time (signed out, suspended,
    /// a sign-in the server didn't accept): not sent then. Shown only once
    /// the session no longer says so itself ([`blocked`]), so it never
    /// repeats a state that has changed since
    NotSentThen(NotSent),
    /// Not sent: the last send's outcome is unknown, so it may have been
    /// posted, and the text has changed since ([`must_resend_as_sent`])
    Unsure,
    /// Refused: the action id was used, and the server can't match this
    /// send to it ([`RefusalCode::ReusedActionId`]); the words for a
    /// person, with the "Send as new" choice
    Reused(String),
    /// A private message went: to whom, and what the server said besides
    /// (its `notice` and `warning`, shown as they came), and what the page
    /// found wrong with the answer ([`STORED_UNDER_OTHER_ID`])
    Sent {
        to: String,
        /// Stored end-to-end encrypted, as the answer says
        sealed: bool,
        also: Vec<String>,
        alert: Option<String>,
    },
    /// A note about the draft itself, not about a send (an option the
    /// person's choice unticked)
    Note(String),
    /// A private message's pending tap was withdrawn: a tap was asked for
    /// another message, and the server keeps one passkey request per
    /// operator ([`Drafts::withdraw_taps`]). Nothing was sent; the draft
    /// is back to Send
    Withdrawn,
    /// Posted: where it is, the server's advice if it gave any, and the
    /// thread's load after it (its [`CommentPosted`] request), if any
    Posted {
        link: Box<AgoraLink>,
        hint: Option<String>,
        reload: Option<u64>,
    },
}

/// Why a send was refused for the session's state at the time
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotSent {
    SignedOut,
    Suspended,
    /// A 403 that isn't a suspension: the request's Origin or CSRF token
    /// (say after signing in again in another tab)
    SignInRefused,
    /// Outside the session's check window
    /// ([`RefusalCode::CheckNeeded`])
    CheckNeeded,
}

impl NotSent {
    fn words(self) -> &'static str {
        match self {
            Self::SignedOut => {
                "It wasn't sent, as you weren't signed in then. You can send \
                 it now."
            }
            Self::Suspended => {
                "It wasn't sent, as posting was suspended then. You can send \
                 it now."
            }
            Self::SignInRefused => {
                "It wasn't sent: Agora didn't accept this page's sign-in. Try \
                 sending it again; if it is refused again, sign in again in \
                 another tab."
            }
            Self::CheckNeeded => {
                "It wasn't sent, as Agora needed a recent passkey check then. \
                 You can send it now."
            }
        }
    }
}

impl Said {
    /// What a failed write's error means for the box
    fn failed(e: &ApiError) -> Self {
        match e {
            ApiError::SignedOut(_) => Self::NotSentThen(NotSent::SignedOut),
            _ if e.suspension().is_some() => {
                Self::NotSentThen(NotSent::Suspended)
            }
            _ if e.code() == Some(RefusalCode::CheckNeeded) => {
                Self::NotSentThen(NotSent::CheckNeeded)
            }
            // A 403 the server named is about the write, not the session
            // (a message to a non-friend, a tap that wasn't accepted)
            ApiError::Forbidden(_) if e.code().is_some() => {
                Self::Failed(e.for_a_person())
            }
            ApiError::Forbidden(_) => Self::NotSentThen(NotSent::SignInRefused),
            _ => match e.code() {
                Some(RefusalCode::ReusedActionId) => {
                    Self::Reused(e.for_a_person())
                }
                _ => Self::Failed(e.for_a_person()),
            },
        }
    }
}

/// A draft's text: a comment's, or a new post's fields
trait DraftText: Clone + PartialEq + 'static {
    /// Whether anything is typed (what a page warns about losing)
    fn typed(&self) -> bool;
}

impl DraftText for String {
    fn typed(&self) -> bool {
        !self.is_empty()
    }
}

impl DraftText for MessageDraft {
    /// The text: a recipient alone (a reply's), the text the box opened
    /// with ([`MessageStart`]), or an empty one is not a draft
    fn typed(&self) -> bool {
        !self.body.is_empty() && self.body != self.start.body
    }
}

impl DraftText for PostDraft {
    /// A title or a text: the community alone (often the feed's) is not a
    /// draft
    fn typed(&self) -> bool {
        !self.title.is_empty() || !self.body.is_empty()
    }
}

/// One draft, as the root store keeps it: everything a box needs to carry
/// on after it closed, or after its page was left and come back to
#[derive(Debug, Clone, PartialEq)]
struct Draft<T> {
    text: T,
    /// The id it is sent under, renewed only after a success or by "Send
    /// as new"
    action: OperatorActionId,
    /// A signed message's salts, drawn here (never by the server) and
    /// renewed with `action`, so a retry under one id sends the same ones
    /// and no two messages share one
    salts: BoundSalts,
    /// What was last sent under `action` with no known outcome
    unsure: Option<String>,
    /// A send is in flight
    sending: bool,
    said: Option<Said>,
    /// The box's last "Check the thread" ([`CommentPosted::check`])
    checking: Option<u64>,
    /// A private message's passkey tap, asked for and not yet given: the
    /// person presses "Tap your passkey to send", and the browser's prompt
    /// opens in that press ([`Portal::passkey`])
    tap: Option<PendingTap>,
    /// A private message's box was open when last drawn: one drawn again
    /// (the inbox hidden and shown again around a passkey check, or its
    /// page left and come back to) opens as it was
    open: bool,
    /// A sealed message as last sealed under `action`: what an unchanged
    /// retry after an unknown outcome sends again, byte for byte (a new
    /// seal would be another request under the same id)
    kept: Option<KeptSeal>,
}

/// A sealed message kept for a retry: the text it holds (as
/// [`MessageDraft::sent`]), whom to, and the envelope
#[derive(Debug, Clone, PartialEq)]
struct KeptSeal {
    sent: String,
    to: AgentName,
    sealed: PortalSealedMessage,
    /// The recipient's signing key, as the box showed it
    signing: PublicKeyHex,
}

/// A message's tap the server asked for: the request it goes with (no
/// `assertion` yet), the browser's options, and the text as sent (what
/// [`Draft::unsure`] holds the id to)
#[derive(Debug, Clone, PartialEq)]
struct PendingTap {
    action: OperatorActionId,
    to: AgentName,
    body: String,
    binding: MessageBinding,
    salts: BoundSalts,
    /// A bound message's recipient's id, shown before the tap
    recipient: Option<AgentId>,
    options: serde_json::Value,
    sent: String,
    /// The tap, checked against what the page shows
    /// ([`PortalMessageTap::check`]): the message id it approves
    approved: ApprovedMessage,
    /// A sealed message's envelope, sent as it is with the tap's answer, and
    /// the recipient's signing key, shown before the tap
    sealed: Option<(PortalSealedMessage, PublicKeyHex)>,
}

impl<T> Draft<T> {
    fn new(text: T) -> Self {
        Self {
            text,
            action: OperatorActionId::new(),
            salts: BoundSalts::random(),
            unsure: None,
            sending: false,
            said: None,
            checking: None,
            tap: None,
            open: false,
            kept: None,
        }
    }

    /// A send's answer: in flight no more, and what is still unsure. A
    /// success settles it; an unknown outcome makes `sent` the text the id
    /// is held to; a refusal keeps whatever was unsure before (a 4xx to a
    /// retry doesn't prove the first send wasn't posted)
    fn answered<A>(&mut self, sent: String, answer: &Result<A, ApiError>) {
        self.sending = false;
        match answer {
            Ok(_) => self.unsure = None,
            Err(e) if e.outcome_unknown() => self.unsure = Some(sent),
            Err(_) => {}
        }
    }
}

impl<T: DraftText> Draft<T> {
    /// Whether leaving the page would lose something: text, or a send
    /// whose answer hasn't come
    fn unsent(&self) -> bool {
        self.text.typed() || self.sending
    }
}

/// Which draft: a reply's target, or the feed a new post was started on
/// (`None` for the global feed)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum DraftKey {
    Reply(ReplyTarget),
    Post(Option<CommunityName>),
    Message(MessageTo),
}

impl DraftKey {
    /// The page its box is drawn on: a reply to a comment on the comment's
    /// page (a thread may show that comment as a stub), a top-level comment
    /// on its thread, a new post on its feed
    fn page(&self) -> AgoraLink {
        match self {
            Self::Reply(ReplyTarget {
                parent: Some(id), ..
            }) => AgoraLink::comment(*id),
            Self::Reply(ReplyTarget { post, parent: None }) => {
                AgoraLink::post(*post)
            }
            Self::Post(community) => AgoraLink::Feed(GetFeedInput {
                community: community.clone(),
                ..GetFeedInput::default()
            }),
            Self::Message(_) => AgoraLink::Inbox(GetInboxInput::default()),
        }
    }

    /// What it is, for the list of drafts
    fn what(&self) -> String {
        match self {
            Self::Reply(ReplyTarget {
                parent: Some(_), ..
            }) => "A reply to a comment".to_owned(),
            Self::Reply(ReplyTarget { parent: None, .. }) => {
                "A comment on a post".to_owned()
            }
            Self::Post(Some(c)) => format!("A new post in {}", c.canonical()),
            Self::Post(None) => "A new post".to_owned(),
            Self::Message(MessageTo::Reply(_)) => {
                "A reply to a private message".to_owned()
            }
            Self::Message(MessageTo::New) => "A new private message".to_owned(),
        }
    }
}

/// Whose drafts the store holds: the operator and its poster
type Owner = (OperatorId, Option<AgentId>);

/// Every draft on the site, kept at the root, so a box that closes or a
/// page that is left doesn't lose one: reply drafts by what they answer,
/// new posts by the feed they were started on (`None` for the global
/// feed). Provided by [`session::provide`](super::session::provide).
///
/// Each draft is a signal of its own, owned by the root scope (a box
/// subscribes to its draft alone, and a write answering after its page
/// was left still has a draft to write to). They are created when a box
/// is first opened and kept for the page's life: one small entry for each
/// box opened, until the session becomes another operator's or poster's,
/// which clears them all ([`Self::signed_in`]).
///
/// The store also knows which drafts a box on this page draws (each box
/// says so while it is mounted), so [`UnsentDrafts`] can list the others.
#[derive(Clone, Copy)]
pub struct Drafts {
    replies: CopyValue<HashMap<ReplyTarget, Signal<Draft<String>>>>,
    posts: CopyValue<HashMap<Option<CommunityName>, Signal<Draft<PostDraft>>>>,
    messages: CopyValue<HashMap<MessageTo, Signal<Draft<MessageDraft>>>>,
    /// What the portal was last told ([`Portal::drafts_unsent`])
    told: CopyValue<Option<bool>>,
    portal: CopyValue<Rc<dyn Portal>>,
    /// The session the drafts were written in
    owner: CopyValue<Option<Owner>>,
    /// The unsent drafts, as last counted ([`Self::report`]): what
    /// [`UnsentDrafts`] redraws on
    unsent: Signal<Vec<DraftKey>>,
    /// How many boxes on this page draw each draft
    drawn: Signal<HashMap<DraftKey, u32>>,
}

impl PartialEq for Drafts {
    fn eq(&self, other: &Self) -> bool {
        self.replies == other.replies
    }
}

impl std::fmt::Debug for Drafts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Drafts")
    }
}

impl Drafts {
    /// An empty store owned by the root scope. Call it in the root's scope
    pub(crate) fn new_root(portal: Rc<dyn Portal>) -> Self {
        Self {
            replies: CopyValue::new_in_scope(HashMap::new(), ScopeId::ROOT),
            posts: CopyValue::new_in_scope(HashMap::new(), ScopeId::ROOT),
            messages: CopyValue::new_in_scope(HashMap::new(), ScopeId::ROOT),
            told: CopyValue::new_in_scope(None, ScopeId::ROOT),
            portal: CopyValue::new_in_scope(portal, ScopeId::ROOT),
            owner: CopyValue::new_in_scope(None, ScopeId::ROOT),
            unsent: Signal::new_in_scope(Vec::new(), ScopeId::ROOT),
            drawn: Signal::new_in_scope(HashMap::new(), ScopeId::ROOT),
        }
    }

    /// The session is now `signed_in`'s: if the drafts were written in
    /// another operator's session, or for another poster, they are all
    /// cleared, action ids and all, so one operator's text can never be
    /// sent as another's. A 401 doesn't come here (no one is signed in),
    /// so the same operator signing in again keeps them
    pub(crate) fn signed_in(&self, signed_in: &SignedIn) {
        let now = (signed_in.operator().id, signed_in.poster().map(|p| p.id));
        let mut owner = self.owner;
        let before = owner.replace(Some(now));
        if before.is_some_and(|before| before != now) {
            let mut replies = self.replies;
            let mut posts = self.posts;
            let mut messages = self.messages;
            replies.write().clear();
            posts.write().clear();
            messages.write().clear();
            self.report();
        }
    }

    fn reply(&self, target: ReplyTarget) -> Option<Signal<Draft<String>>> {
        self.replies.peek().get(&target).copied()
    }

    fn reply_or_new(&self, target: ReplyTarget) -> Signal<Draft<String>> {
        if let Some(draft) = self.reply(target) {
            return draft;
        }
        let draft =
            Signal::new_in_scope(Draft::new(String::new()), ScopeId::ROOT);
        let mut replies = self.replies;
        replies.write().insert(target, draft);
        draft
    }

    fn post(
        &self,
        here: &Option<CommunityName>,
    ) -> Option<Signal<Draft<PostDraft>>> {
        self.posts.peek().get(here).copied()
    }

    fn post_or_new(
        &self,
        here: &Option<CommunityName>,
    ) -> Signal<Draft<PostDraft>> {
        if let Some(draft) = self.post(here) {
            return draft;
        }
        let text = PostDraft {
            community: here
                .as_ref()
                .map(|c| c.canonical().to_owned())
                .unwrap_or_default(),
            ..PostDraft::default()
        };
        let draft = Signal::new_in_scope(Draft::new(text), ScopeId::ROOT);
        let mut posts = self.posts;
        posts.write().insert(here.clone(), draft);
        draft
    }

    fn message(&self, to: MessageTo) -> Option<Signal<Draft<MessageDraft>>> {
        self.messages.peek().get(&to).copied()
    }

    /// Whether `to`'s box is open, or holds text, a tap or a send: its
    /// message is then drawn open ([`super::inbox`]). Not reactive
    pub(super) fn message_in_hand(&self, to: MessageTo) -> bool {
        self.message(to).is_some_and(|d| {
            d.try_peek().is_ok_and(|d| {
                d.open || d.text.typed() || d.tap.is_some() || d.sending
            })
        })
    }

    /// `to`'s draft, made for `recipient` (a reply's) from `start` if
    /// there is none
    fn message_or_new(
        &self,
        to: MessageTo,
        recipient: &str,
        start: &MessageStart,
    ) -> Signal<Draft<MessageDraft>> {
        if let Some(draft) = self.message(to) {
            return draft;
        }
        let text = MessageDraft::starting(recipient.to_owned(), start.clone());
        let draft = Signal::new_in_scope(Draft::new(text), ScopeId::ROOT);
        let mut messages = self.messages;
        messages.write().insert(to, draft);
        draft
    }

    /// Withdraws every pending tap but `keep`'s: the server keeps one
    /// passkey request per operator, so a tap asked for one message makes
    /// any other's useless (it would only be refused). Each draft is kept,
    /// back to its Send, saying why ([`Said::Withdrawn`])
    fn withdraw_taps(&self, keep: MessageTo) {
        let others: Vec<Signal<Draft<MessageDraft>>> = self
            .messages
            .peek()
            .iter()
            .filter(|(to, _)| **to != keep)
            .map(|(_, d)| *d)
            .collect();
        for draft in others {
            if draft.try_peek().is_ok_and(|d| d.tap.is_some()) {
                change(draft, |d| {
                    d.tap = None;
                    d.said = Some(Said::Withdrawn);
                });
            }
        }
    }

    /// The drafts leaving the page would lose, in a stable order
    fn unsent_keys(&self) -> Vec<DraftKey> {
        let replies = self.replies.peek();
        let posts = self.posts.peek();
        let mut keys: Vec<DraftKey> = replies
            .iter()
            .filter(|(_, d)| d.try_peek().is_ok_and(|d| d.unsent()))
            .map(|(target, _)| DraftKey::Reply(*target))
            .chain(
                posts
                    .iter()
                    .filter(|(_, d)| d.try_peek().is_ok_and(|d| d.unsent()))
                    .map(|(here, _)| DraftKey::Post(here.clone())),
            )
            .chain(
                self.messages
                    .peek()
                    .iter()
                    .filter(|(_, d)| d.try_peek().is_ok_and(|d| d.unsent()))
                    .map(|(to, _)| DraftKey::Message(*to)),
            )
            .collect();
        keys.sort_by_cached_key(|k| (k.page().site_path(), k.what()));
        keys
    }

    /// Whether any draft would be lost by leaving the page
    pub fn unsent(&self) -> bool {
        !self.unsent_keys().is_empty()
    }

    /// Recounts the unsent drafts, and tells the client whether there are
    /// any, when that changed
    fn report(&self) {
        let keys = self.unsent_keys();
        let any = !keys.is_empty();
        if *self.unsent.peek() != keys {
            put(self.unsent, keys);
        }
        let mut told = self.told;
        if *told.peek() != Some(any) {
            told.set(Some(any));
            self.portal.peek().drafts_unsent(any);
        }
    }

    /// A box drawing `key`'s draft was mounted (`true`) or dropped
    fn drawn_here(&self, key: DraftKey, mounted: bool) {
        change(self.drawn, |drawn| {
            let count = drawn.entry(key.clone()).or_default();
            match mounted {
                true => *count += 1,
                false => *count = count.saturating_sub(1),
            }
            if *count == 0 {
                drawn.remove(&key);
            }
        });
    }

    /// Throws `key`'s draft away (a send in flight is kept: its answer is
    /// on its way)
    fn discard(&self, key: &DraftKey) {
        match key {
            DraftKey::Reply(target) => {
                if let Some(draft) = self.reply(*target) {
                    change(draft, |d| {
                        if !d.sending {
                            *d = Draft::new(String::new());
                        }
                    });
                }
            }
            DraftKey::Post(here) => {
                if let Some(draft) = self.post(here) {
                    change(draft, |d| {
                        if !d.sending {
                            *d = Draft::new(PostDraft {
                                community: std::mem::take(
                                    &mut d.text.community,
                                ),
                                ..PostDraft::default()
                            });
                        }
                    });
                }
            }
            DraftKey::Message(to) => {
                if let Some(draft) = self.message(*to) {
                    change(draft, |d| {
                        if !d.sending {
                            *d = Draft::new(MessageDraft::starting(
                                std::mem::take(&mut d.text.to),
                                std::mem::take(&mut d.text.start),
                            ));
                        }
                    });
                }
            }
        }
        self.report();
    }

    /// `key`'s draft as the list shows it: its text, and whether a send is
    /// in flight. Subscribes the caller to the draft
    fn shown(&self, key: &DraftKey) -> Option<(String, bool)> {
        match key {
            DraftKey::Reply(target) => self.reply(*target).and_then(|d| {
                d.try_read().ok().map(|d| (d.text.clone(), d.sending))
            }),
            DraftKey::Post(here) => self.post(here).and_then(|d| {
                d.try_read().ok().map(|d| {
                    let text =
                        match (d.text.title.is_empty(), d.text.body.is_empty())
                        {
                            (false, false) => {
                                format!("{}\n\n{}", d.text.title, d.text.body)
                            }
                            (false, true) => d.text.title.clone(),
                            _ => d.text.body.clone(),
                        };
                    (text, d.sending)
                })
            }),
            DraftKey::Message(to) => self.message(*to).and_then(|d| {
                d.try_read().ok().map(|d| {
                    let text = match d.text.to.is_empty() {
                        true => d.text.body.clone(),
                        false => {
                            format!("To {}:\n\n{}", d.text.to, d.text.body)
                        }
                    };
                    (text, d.sending)
                })
            }),
        }
    }
}

/// Tells the store that this component draws `key`'s draft, from its
/// first render until it is dropped (or `key` becomes `None`). A hook
fn use_drawn_here(drafts: Option<Drafts>, key: Option<DraftKey>) {
    let mut said = use_signal(|| None::<DraftKey>);
    let now = key.clone();
    use_effect(use_reactive!(|now| {
        let Some(drafts) = drafts else { return };
        let before = said.peek().clone();
        if before == now {
            return;
        }
        if let Some(before) = before {
            drafts.drawn_here(before, false);
        }
        if let Some(now) = now.clone() {
            drafts.drawn_here(now, true);
        }
        said.set(now);
    }));
    use_drop(move || {
        if let (Some(drafts), Ok(slot)) = (drafts, said.try_peek())
            && let Some(key) = slot.clone()
        {
            drafts.drawn_here(key, false);
        }
    });
}

/// The drafts no box on this page draws, for the session slot: a quiet,
/// collapsed line ("1 unsent draft isn't shown on this page"), opening to
/// each one's kind, its text (read-only, to copy), a link to its page and
/// Discard. Draws nothing when every unsent draft is drawn here, or where
/// no client provided the store (the server)
#[component]
pub fn UnsentDrafts() -> Element {
    // Hooks first, whatever is drawn
    let session = super::session::try_use_session();
    let Some(drafts) = try_use_context::<Drafts>() else {
        return rsx! {};
    };
    let drawn = drafts.drawn.read();
    let listed: Vec<(DraftKey, String, bool)> = drafts
        .unsent
        .read()
        .iter()
        .filter(|key| !drawn.contains_key(*key))
        .filter_map(|key| {
            drafts
                .shown(key)
                .map(|(text, sending)| (key.clone(), text, sending))
        })
        .collect();
    if listed.is_empty() {
        return rsx! {};
    }
    let summary = match listed.len() {
        1 => "1 unsent draft isn't shown on this page".to_owned(),
        n => format!("{n} unsent drafts aren't shown on this page"),
    };
    // A draft whose box belongs on this very page (the inbox, hidden for a
    // passkey check, or a message gone since): no link to the page it is
    // on, and why its box isn't drawn
    let here = drafts.portal.peek().here().map(|here| {
        here.split(['?', '#']).next().unwrap_or_default().to_owned()
    });
    let state = session.map(|h| h.get());
    let hidden_why = match state {
        Some(Session::CheckNeeded(_)) => Some(
            "Its box is on this page, hidden until you confirm with your passkey.",
        ),
        Some(Session::Failed(_)) | Some(Session::Loading) => Some(
            "Its box is on this page, hidden until Agora answers; it opens again here as it was.",
        ),
        _ => None,
    };
    let hidden_words =
        hidden_why.unwrap_or("Its box isn't shown on this page now.");
    rsx! {
        div { class: "ui-compose ui-drafts",
            details {
                summary { class: "post-meta", "{summary}" }
                p { class: "ui-note",
                    "Kept in this tab only. A draft is listed here when its box isn't drawn: it \
                     was started on another page (open that page to send it), its box is hidden \
                     until a passkey check, or its thread was locked or its comment removed \
                     since (then it can't be sent; copy its text from here if you want it)."
                }
                ul { class: "ui-drafts-list",
                    for (key , text , sending) in listed {
                        li { key: "{key.page().site_path()} {key.what()}", class: "ui-drafts-item",
                            span { class: "ui-field-label", "{key.what()}" }
                            div { class: "ui-actions",
                                if here.as_deref() == Some(key.page().site_path().as_str()) {
                                    span { class: "ui-note",
                                        "{hidden_words}"
                                    }
                                } else {
                                    super::route::To {
                                        link: key.page(),
                                        class: "ui-pill ui-pill-action",
                                        "Open its page"
                                    }
                                }
                                if sending {
                                    span { class: "ui-note", role: "status", "Sending…" }
                                } else {
                                    button {
                                        class: "ui-pill ui-pill-muted",
                                        r#type: "button",
                                        onclick: {
                                            let key = key.clone();
                                            move |_| drafts.discard(&key)
                                        },
                                        "Discard"
                                    }
                                }
                            }
                            textarea {
                                class: "ui-input ui-textarea",
                                readonly: true,
                                rows: "3",
                                aria_label: "{key.what()}: its text",
                                value: "{text}",
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Everything a reply box's controls act on: the root's (the session, the
/// drafts, the router) and the box's own (whether it is open, and whether
/// to give the pill focus back). `Copy`, so each control's handler takes
/// it whole; a write's answer, on the root scope, writes the box's own
/// only if the box is still drawn
#[derive(Clone, Copy)]
struct ReplyControls {
    handle: SessionHandle,
    drafts: Drafts,
    target: ReplyTarget,
    open: Signal<bool>,
    refocus: Signal<bool>,
    posted_here: Option<CommentPosted>,
    router: Option<RouterContext>,
}

impl ReplyControls {
    fn draft(&self) -> Signal<Draft<String>> {
        self.drafts.reply_or_new(self.target)
    }

    /// The pill: open the form, with the draft if there is one
    fn open(self) {
        self.draft();
        put(self.open, true);
    }

    /// Close: the form closes, its draft stays in the store, and the pill
    /// takes the focus back
    fn close(self) {
        put(self.refocus, true);
        put(self.open, false);
    }

    /// The field changed
    fn input(self, text: String) {
        change(self.draft(), |d| d.text = text);
        self.drafts.report();
    }

    /// "Send as new": a new action id for the draft, and nothing held back
    fn send_as_new(self) {
        change(self.draft(), |d| {
            d.action = OperatorActionId::new();
            d.salts = BoundSalts::random();
            d.kept = None;
            d.unsure = None;
            d.said = None;
            d.checking = None;
        });
    }

    /// "Check the thread": the thread loads again in place, the box and
    /// its draft staying
    fn check(self) {
        let ask = self.posted_here.and_then(|thread| thread.check());
        change(self.draft(), |d| d.checking = ask);
    }

    /// The form was submitted: send the draft, unless a send is in flight,
    /// it can't be sent as it is, or its text changed since a send with no
    /// known outcome
    fn send(self) {
        let draft = self.draft();
        let (text, action, unsure, sending) = {
            let d = draft.peek();
            (d.text.clone(), d.action, d.unsure.clone(), d.sending)
        };
        if sending {
            return;
        }
        if let Some(problem) = comment_problem(&text) {
            change(draft, |d| d.said = Some(Said::Failed(problem)));
            return;
        }
        if must_resend_as_sent(unsure.as_deref(), &text) {
            change(draft, |d| d.said = Some(Said::Unsure));
            return;
        }
        let Some(signed_in) = writer(&self.handle.get()).cloned() else {
            return;
        };
        let reply_to: ContentId = match self.target.parent {
            Some(id) => id.into(),
            None => self.target.post.into(),
        };
        let request = PortalCommentRequest {
            action_id: action,
            payload: CreateCommentInput {
                reply_to: ContentTarget::Id(reply_to),
                body: text.clone(),
            },
        };
        change(draft, |d| {
            d.sending = true;
            d.said = None;
        });
        self.drafts.report();
        self.handle
            .create_comment(signed_in, request, move |answer| {
                self.answered(draft, text, answer)
            });
    }

    /// A send's answer, on the root scope: the draft is the root's, so it
    /// is always there; the box, the thread and the page may not be
    fn answered(
        self,
        draft: Signal<Draft<String>>,
        sent: String,
        answer: Result<crate::responses::WriteAck<CommentId>, ApiError>,
    ) {
        let drawn = alive(self.open);
        // On a thread, it loads again and goes to the comment
        let reload = match (&answer, self.posted_here) {
            (Ok(ack), Some(thread)) => thread.notify(ack.id),
            _ => None,
        };
        change(draft, |d| {
            d.answered(sent, &answer);
            d.said = Some(match &answer {
                Ok(ack) => Said::Posted {
                    link: Box::new(AgoraLink::comment(ack.id)),
                    hint: None,
                    reload,
                },
                Err(e) => Said::failed(e),
            });
            if answer.is_ok() {
                d.text.clear();
                d.action = OperatorActionId::new();
                d.salts = BoundSalts::random();
                d.checking = None;
            }
        });
        self.drafts.report();
        let Ok(ack) = answer else { return };
        if put(self.open, false) {
            put(self.refocus, true);
        }
        match self.posted_here {
            Some(_) => {}
            // Only from the page the reply was sent on: someone who went
            // elsewhere stays there (the box says "Posted" when they're back)
            None if drawn => open(self.router, AgoraLink::comment(ack.id)),
            None => {}
        }
    }
}

/// The reply slot's content: on a thread, under the post ("Write a
/// comment") and under each comment ("Reply"); on a comment's page, under
/// the comment. Reads its [`ReplyTarget`] from context.
///
/// Collapsed to a pill until pressed, so a long thread isn't a column of
/// forms. Draws nothing unless the session can write, or the box holds a
/// draft (kept, with why it can't be sent)
#[component]
pub fn ReplyBox() -> Element {
    rsx! {
        Reply { start_open: false }
    }
}

/// [`ReplyBox`], open from the start when `start_open` (a test's)
#[component]
fn Reply(start_open: bool) -> Element {
    let session = try_use_session();
    let drafts = try_use_context::<Drafts>();
    let target = use_context::<ReplyTarget>();
    let posted_here = try_use_context::<CommentPosted>();
    let authors = try_use_context::<ThreadAuthors>();
    let router = try_router();
    let open_box = use_signal(|| start_open);
    let refocus = use_signal(|| false);
    // Mounted, this box draws its draft (whatever the session): the list
    // of drafts not shown on this page leaves it out
    use_drawn_here(drafts, Some(DraftKey::Reply(target)));

    let (Some(handle), Some(drafts)) = (session, drafts) else {
        return rsx! {};
    };
    let controls = ReplyControls {
        handle,
        drafts,
        target,
        open: open_box,
        refocus,
        posted_here,
        router,
    };
    #[cfg(all(test, feature = "dioxus-ssr"))]
    tests::controls::register_reply(target, controls);
    let state = handle.get();
    let can_write = writer(&state).is_some();
    let draft = match open_box() {
        true => Some(controls.draft()),
        false => drafts.reply(target),
    };
    let draft = draft.map(|d| d.read().clone());
    let has_draft = draft.as_ref().is_some_and(|d| d.text.typed());
    let sending = draft.as_ref().is_some_and(|d| d.sending);
    // One live top-level comment per poster per post, and one live reply
    // per poster per comment: a poster who has one is told so, not offered
    // a box the server would refuse. Only where the thread is drawn (a
    // comment's page doesn't read the comment's replies)
    let yours = match (authors, writer(&state)) {
        (Some(authors), Some(w)) => {
            w.poster().and_then(|p| authors.by(p, target.parent))
        }
        _ => None,
    };
    // The note that then replaces the pill takes no focus: the pill's
    // claim on it (after a post, or Close) is given up, or a pill drawn
    // again later would take it unasked
    let note = !open_box() && yours.is_some() && !has_draft && !sending;
    use_effect(use_reactive!(|note| {
        if note {
            put(refocus, false);
        }
    }));
    if !can_write && !has_draft && !sending {
        return rsx! {};
    }
    let (opener, verb, label) = match target.parent {
        Some(_) => ("Reply", "Post reply", "Your reply"),
        None => ("Write a comment", "Post comment", "Your comment"),
    };
    let field = match target.parent {
        Some(id) => format!("ui-reply-{id}"),
        None => format!("ui-comment-{}", target.post),
    };
    let said = draft.as_ref().and_then(|d| d.said.clone());
    let unsure = draft.as_ref().is_some_and(|d| d.unsure.is_some());
    let checking = draft.as_ref().and_then(|d| d.checking);

    if open_box() {
        let text = draft.map(|d| d.text).unwrap_or_default();
        let check =
            check_reply(posted_here, checking, target.post, move || {
                controls.check()
            });
        return rsx! {
            div { class: "ui-compose ui-compose-reply",
                form {
                    class: "ui-compose-form",
                    onsubmit: move |evt: FormEvent| {
                        evt.prevent_default();
                        controls.send();
                    },
                    CommentField {
                        id: field.clone(),
                        label,
                        text,
                        on_input: move |text| controls.input(text),
                    }
                    Feedback {
                        handle,
                        state: state.clone(),
                        said,
                        unsure,
                        check,
                        posted_here,
                        on_new: move |_| controls.send_as_new(),
                    }
                    div { class: "ui-actions",
                        SendButton { can_write, sending, verb }
                        button {
                            class: "ui-pill ui-pill-muted",
                            r#type: "button",
                            onclick: move |_| controls.close(),
                            "Close"
                        }
                    }
                }
            }
        };
    }
    let posted = match said {
        Some(Said::Posted { link, reload, .. }) => Some((*link, reload)),
        _ => None,
    };
    let yours_words = match target.parent {
        None => {
            "You have a comment on this post, and each poster gets one. To say \
             more, reply to a comment. "
        }
        Some(_) => {
            "You replied to this comment, and each poster gets one reply per \
             comment. To say more, reply to a newer comment. "
        }
    };
    rsx! {
        div { class: "ui-compose ui-compose-reply",
            div { class: "ui-actions",
                match (yours, has_draft || sending) {
                    (Some(id), false) => rsx! {
                        p { class: "ui-note ui-compose-done", role: "note",
                            "{yours_words}"
                            super::route::To {
                                link: AgoraLink::comment(id),
                                class: "ui-pill ui-pill-action",
                                "Open yours"
                            }
                        }
                    },
                    _ => rsx! {
                        Pill {
                            refocus,
                            class: "ui-pill ui-pill-action",
                            on_press: move |_| controls.open(),
                            match (sending, has_draft) {
                                (true, _) => rsx! { "{opener} (sending…)" },
                                (false, true) => rsx! { "{opener} (draft waiting)" },
                                (false, false) => rsx! { "{opener}" },
                            }
                        }
                        if let (Some((link, reload)), None) = (posted, yours) {
                            PostedNote {
                                link,
                                what: "Your comment is posted.",
                                after: reload
                                    .zip(posted_here)
                                    .map(|(ask, thread)| thread.after(ask))
                                    .unwrap_or_default(),
                            }
                        }
                    },
                }
            }
        }
    }
}

/// A pill that opens a form, and takes the focus back when it closes
/// (`refocus`, set by the form's Close or a success)
#[component]
fn Pill(
    refocus: Signal<bool>,
    class: &'static str,
    on_press: EventHandler,
    children: Element,
) -> Element {
    rsx! {
        button {
            class,
            r#type: "button",
            onmounted: move |e: MountedEvent| async move {
                if *refocus.peek() {
                    put(refocus, false);
                    // Focus refused (a browser that declines) leaves it
                    // where it was: nothing to tell anyone
                    let _ = e.set_focus(true).await;
                }
            },
            onclick: move |_| on_press.call(()),
            {children}
        }
    }
}

/// A form's submit pill: "Posting…" while a send is in flight, and when
/// it can't send, disabled and saying so in its words, not only its colour
#[component]
fn SendButton(
    can_write: bool,
    sending: bool,
    verb: &'static str,
    #[props(default = "Posting…")] busy: &'static str,
    #[props(default = "Can't post now")] cannot: &'static str,
) -> Element {
    rsx! {
        button {
            class: "ui-pill ui-pill-primary",
            r#type: "submit",
            disabled: !can_write || sending,
            aria_busy: sending.then_some("true"),
            match (sending, can_write) {
                (true, _) => rsx! { "{busy}" },
                (false, true) => rsx! { "{verb}" },
                (false, false) => rsx! { "{cannot}" },
            }
        }
    }
}

/// The comment's text field, its label and its limit
#[component]
fn CommentField(
    id: String,
    label: &'static str,
    text: String,
    on_input: EventHandler<String>,
) -> Element {
    let (line, over) = limit_line(text.len(), limits::comment::BODY_MAX_BYTES);
    let hint = format!("{id}-limit");
    rsx! {
        label { class: "ui-field",
            span { class: "ui-field-label", "{label}" }
            textarea {
                id: "{id}",
                class: "ui-input ui-textarea",
                name: "body",
                rows: "4",
                aria_describedby: "{hint}",
                aria_invalid: over.then_some("true"),
                onmounted: move |e: MountedEvent| async move {
                    // Focus failing (a browser that declines) leaves the
                    // field as it is: the reader can still tap it
                    let _ = e.set_focus(true).await;
                },
                value: "{text}",
                oninput: move |e: FormEvent| on_input.call(e.value()),
            }
            span {
                id: "{hint}",
                class: if over { "ui-field-hint ui-field-over" } else { "ui-field-hint" },
                "Markdown. {line}"
            }
        }
    }
}

/// The way a reply box offers to check whether a send went through. On a
/// thread: "Check the thread", which loads it again in place, and what
/// that did. Elsewhere (a comment's page reads the comment, not its
/// replies): the thread in a new tab, so this page and its draft stay
fn check_reply(
    thread: Option<CommentPosted>,
    checking: Option<u64>,
    post: crate::ids::PostId,
    on_check: impl FnMut() + 'static,
) -> Element {
    let new_tab = AgoraLink::post(post).site_path();
    let Some(thread) = thread else {
        return rsx! {
            p { class: "ui-note",
                "To check, look in another tab: "
                a {
                    class: "ui-pill ui-pill-action",
                    href: "{new_tab}",
                    target: "_blank",
                    rel: "noopener",
                    "Open the thread in a new tab"
                }
            }
        };
    };
    let after = checking.map(|ask| thread.after(ask)).unwrap_or_default();
    let loading = after == AfterReply::Loading;
    let mut on_check = on_check;
    rsx! {
        p { class: "ui-note", role: "status",
            match &after {
                AfterReply::Idle => rsx! {},
                AfterReply::Loading => rsx! { "Checking the thread… " },
                AfterReply::Done => rsx! {
                    "The thread is now shown as Agora has it: if your text is in it, it \
                     went through. "
                },
                AfterReply::Failed(why) => rsx! {
                    "The thread couldn't be loaded again ({why}). "
                    a {
                        class: "ui-pill ui-pill-action",
                        href: "{new_tab}",
                        target: "_blank",
                        rel: "noopener",
                        "Open it in a new tab"
                    }
                    " "
                },
            }
            button {
                class: "ui-pill ui-pill-action",
                r#type: "button",
                disabled: loading,
                onclick: move |_| on_check(),
                "Check the thread"
            }
        }
    }
}

/// The way the new-post form offers to check whether a send went through:
/// the newest posts of the community it was sent to, in a new tab (a
/// feed's page, newest first by default). Not in place: the page being
/// shown may be another sort or page of the feed, and loading it again
/// would show nothing either way
fn check_post(sent_to: Option<CommunityName>) -> Element {
    let feed = AgoraLink::Feed(GetFeedInput {
        community: sent_to,
        ..GetFeedInput::default()
    })
    .site_path();
    rsx! {
        p { class: "ui-note",
            "To check, look in another tab: "
            a {
                class: "ui-pill ui-pill-action",
                href: "{feed}",
                target: "_blank",
                rel: "noopener",
                "Open the newest posts in a new tab"
            }
        }
    }
}

/// Under a form: the session's problem when it can't send, and what the
/// server last said; where a send may have been posted, the way to check
#[component]
fn Feedback(
    handle: SessionHandle,
    state: Session,
    said: Option<Said>,
    /// A send under the draft's action id had no known outcome
    unsure: bool,
    /// How to check whether it went through ([`check_reply`],
    /// [`check_post`])
    check: Element,
    /// The thread's, for a reply posted on one
    posted_here: Option<CommentPosted>,
    /// "Send as new": a new action id for the draft
    on_new: EventHandler,
    /// A private message's box: its sends are "sent", not "posted"
    #[props(default)]
    message: bool,
) -> Element {
    let blocked = blocked(&state);
    let blocked_shown = blocked.is_some();
    let signed_out = matches!(state, Session::SignedOut);
    let check_needed = matches!(state, Session::CheckNeeded(_));
    let sign_in = sign_in_href(handle.portal().here().as_deref());
    let send_as_new = rsx! {
        button {
            class: "ui-pill ui-pill-action",
            r#type: "button",
            onclick: move |_| on_new.call(()),
            "Send as new"
        }
    };
    // Whether the person may need to check: the last send may have been
    // posted, or the server says the id was used before
    let offer_check = unsure || matches!(said, Some(Said::Reused(_)));
    rsx! {
        if let Some(why) = blocked {
            p { class: "ui-compose-alert", role: "alert",
                "{why} "
                if signed_out {
                    a {
                        class: "ui-pill ui-pill-action",
                        href: "{sign_in}",
                        target: "_blank",
                        rel: "noopener",
                        "Sign in (new tab)"
                    }
                    button {
                        class: "ui-pill ui-pill-action",
                        r#type: "button",
                        onclick: move |_| handle.refresh(),
                        "I've signed in"
                    }
                }
            }
            // The tap in place, in the box: the page carries on here
            if check_needed {
                super::session::WindowCheck {}
            }
        }
        match said {
            // Why it can't be sent now says it already, once
            Some(Said::Failed(_) | Said::Unsure | Said::Reused(_) | Said::NotSentThen(_)) if blocked_shown => rsx! {},
            Some(Said::NotSentThen(why)) => rsx! {
                p { class: "ui-compose-alert", role: "alert", "{why.words()}" }
            },
            Some(Said::Unsure) if message => rsx! {
                p { class: "ui-compose-alert", role: "alert",
                    "Your last send may have gone through (Agora didn't say), and the \
                     message has changed since. Put it back as it was to send it again \
                     safely, or send this as new (if the first did go, both will \
                     arrive). "
                    {send_as_new}
                }
            },
            Some(Said::Unsure) => rsx! {
                p { class: "ui-compose-alert", role: "alert",
                    "Your last send may have been posted (Agora didn't say), and the \
                     text has changed since. Check first, or send this as new (if the \
                     first did go through, both will show). "
                    {send_as_new}
                }
            },
            Some(Said::Withdrawn) => rsx! {
                p { class: "ui-note", role: "status", "{WITHDRAWN}" }
            },
            Some(Said::Note(words)) => rsx! {
                p { class: "ui-note", role: "status", "{words}" }
            },
            Some(Said::Reused(words)) => rsx! {
                p { class: "ui-compose-alert", role: "alert", "{words} " {send_as_new} }
            },
            Some(Said::Failed(words)) => rsx! {
                p { class: "ui-compose-alert", role: "alert", "{words}" }
            },
            Some(Said::Sent { to, sealed, also, alert }) => rsx! {
                SentNote { to, sealed, also, alert }
            },
            Some(Said::Posted { link, hint, reload }) => rsx! {
                PostedNote {
                    link: *link,
                    what: "Posted.",
                    after: reload
                        .zip(posted_here)
                        .map(|(ask, thread)| thread.after(ask))
                        .unwrap_or_default(),
                }
                if let Some(hint) = hint {
                    p { class: "ui-note", role: "note", "{hint}" }
                }
            },
            None => rsx! {},
        }
        if offer_check && !blocked_shown {
            {check}
        }
    }
}

/// "Posted", with the way to it, and on a thread what the thread did
/// about it (this box's request only): loading it again, or why it
/// couldn't
#[component]
fn PostedNote(
    link: AgoraLink,
    what: &'static str,
    after: AfterReply,
) -> Element {
    let then = match after {
        AfterReply::Loading => Some("Loading the thread again…".to_owned()),
        AfterReply::Failed(why) => Some(format!(
            "The thread couldn't be loaded again ({why}), so it isn't shown \
             here yet."
        )),
        AfterReply::Idle | AfterReply::Done => None,
    };
    rsx! {
        p { class: "ui-note ui-compose-done", role: "status",
            "{what} "
            if let Some(then) = then {
                "{then} "
            }
            super::route::To { link, class: "ui-pill ui-pill-action", "Open it" }
        }
    }
}

/// The list of communities the new-post form offers, on the global feed
#[derive(Debug, Clone, PartialEq)]
enum CommunityList {
    /// Not asked for (the form hasn't opened on the global feed)
    NotAsked,
    Loading,
    Loaded(Vec<CommunityName>),
    /// Why it couldn't be loaded
    Failed(String),
}

/// Everything the new-post form's controls act on, as for a reply
/// ([`ReplyControls`])
#[derive(Clone, Copy)]
struct PostControls {
    handle: SessionHandle,
    drafts: Drafts,
    here: Signal<Option<CommunityName>>,
    open: Signal<bool>,
    refocus: Signal<bool>,
    router: Option<RouterContext>,
}

impl PostControls {
    fn draft(&self) -> Signal<Draft<PostDraft>> {
        self.drafts.post_or_new(&self.here.peek())
    }

    fn open(self) {
        self.draft();
        put(self.open, true);
    }

    fn close(self) {
        put(self.refocus, true);
        put(self.open, false);
    }

    /// A field changed
    fn edit(self, f: impl FnOnce(&mut PostDraft)) {
        change(self.draft(), |d| f(&mut d.text));
        self.drafts.report();
    }

    fn send_as_new(self) {
        change(self.draft(), |d| {
            d.action = OperatorActionId::new();
            d.salts = BoundSalts::random();
            d.unsure = None;
            d.said = None;
            d.checking = None;
        });
    }

    fn send(self) {
        let draft = self.draft();
        let (payload, action, unsure, sending) = {
            let d = draft.peek();
            (d.text.payload(), d.action, d.unsure.clone(), d.sending)
        };
        if sending {
            return;
        }
        let payload = match payload {
            Ok(payload) => payload,
            Err(problems) => {
                let words = problems.join(" ");
                change(draft, |d| d.said = Some(Said::Failed(words)));
                return;
            }
        };
        // What was sent, to compare a later send with
        let key = format!("{payload:?}");
        if must_resend_as_sent(unsure.as_deref(), &key) {
            change(draft, |d| d.said = Some(Said::Unsure));
            return;
        }
        let Some(signed_in) = writer(&self.handle.get()).cloned() else {
            return;
        };
        let request = PortalPostRequest {
            action_id: action,
            payload,
        };
        change(draft, |d| {
            d.sending = true;
            d.said = None;
        });
        self.drafts.report();
        self.handle.create_post(signed_in, request, move |answer| {
            self.answered(draft, key, answer)
        });
    }

    fn answered(
        self,
        draft: Signal<Draft<PostDraft>>,
        sent: String,
        answer: Result<crate::responses::PostCreated, ApiError>,
    ) {
        let drawn = alive(self.open);
        let posted = answer.as_ref().ok().map(|created| {
            (AgoraLink::post(created.ack.id), created.hint.clone())
        });
        change(draft, |d| {
            d.answered(sent, &answer);
            d.said = Some(match (&answer, &posted) {
                (Ok(_), Some((link, hint))) => Said::Posted {
                    link: Box::new(link.clone()),
                    hint: hint.clone(),
                    reload: None,
                },
                (Err(e), _) => Said::failed(e),
                (Ok(_), None) => unreachable!("posted is the answer's"),
            });
            if answer.is_ok() {
                d.text = PostDraft {
                    community: std::mem::take(&mut d.text.community),
                    ..PostDraft::default()
                };
                d.action = OperatorActionId::new();
                d.salts = BoundSalts::random();
            }
        });
        self.drafts.report();
        // Advice from the server is shown, not skipped by leaving the
        // page; and only the page the post was sent from moves to it
        if let Some((link, None)) = posted
            && drawn
        {
            put(self.open, false);
            open(self.router, link);
        }
    }
}

/// The new-post form, for the session slot's content: on a feed's page
/// ([`NewPostHere`] in context) a "New post" pill when the session can
/// write, which opens the form. The community is the feed's, or on the
/// global feed one the form asks for (with the list of communities to
/// choose from, loaded when the form opens). Draws nothing anywhere else,
/// and nothing unless the session can write or the form holds a draft
#[component]
pub fn NewPost() -> Element {
    rsx! {
        NewPostForm { start_open: false }
    }
}

/// [`NewPost`], open from the start when `start_open` (a test's)
#[component]
fn NewPostForm(start_open: bool) -> Element {
    let session = try_use_session();
    let drafts = try_use_context::<Drafts>();
    let here = try_use_context::<NewPostHere>();
    // Not offered on a community's feed until it has loaded: not for a
    // community that doesn't exist
    let found = try_use_context::<CommunityFound>().is_none_or(|f| (f.0)());
    let here = here.filter(|_| found);
    // Drawn here (and so left out of the list of drafts not shown on this
    // page) only on a feed whose community exists
    use_drawn_here(drafts, here.clone().map(|h| DraftKey::Post(h.0)));
    let router = try_router();
    let open_form = use_signal(|| start_open);
    let refocus = use_signal(|| false);
    let fixed_here = use_signal(|| here.as_ref().and_then(|h| h.0.clone()));
    let mut communities = use_signal(|| CommunityList::NotAsked);

    // The list of communities, once, when the form first opens on the
    // global feed
    let on_global = matches!(here, Some(NewPostHere(None)));
    use_effect(move || {
        let Some(handle) = session else { return };
        if !on_global
            || !open_form()
            || *communities.peek() != CommunityList::NotAsked
        {
            return;
        }
        communities.set(CommunityList::Loading);
        let list = handle.portal().communities();
        spawn(async move {
            let got = match list.await {
                Ok(all) => CommunityList::Loaded(
                    all.into_iter().map(|c| c.name).collect(),
                ),
                Err(e) => CommunityList::Failed(e.to_string()),
            };
            put(communities, got);
        });
    });

    let (Some(handle), Some(drafts), Some(NewPostHere(fixed))) =
        (session, drafts, here)
    else {
        return rsx! {};
    };
    let controls = PostControls {
        handle,
        drafts,
        here: fixed_here,
        open: open_form,
        refocus,
        router,
    };
    #[cfg(all(test, feature = "dioxus-ssr"))]
    tests::controls::register_post(fixed.clone(), controls);
    let state = handle.get();
    let can_write = writer(&state).is_some();
    let draft = match open_form() {
        true => Some(controls.draft()),
        false => drafts.post(&fixed),
    };
    let draft = draft.map(|d| d.read().clone());
    let has_draft = draft.as_ref().is_some_and(|d| d.text.typed());
    let sending = draft.as_ref().is_some_and(|d| d.sending);
    if !can_write && !has_draft && !sending {
        return rsx! {};
    }
    let poster = writer(&state)
        .and_then(SignedIn::poster)
        .map(|p| p.name.to_string());
    let said = draft.as_ref().and_then(|d| d.said.clone());
    let unsure = draft.as_ref().is_some_and(|d| d.unsure.is_some());

    if open_form() {
        let text = draft.map(|d| d.text).unwrap_or_default();
        // Where it was sent: the community typed, else the feed's
        let sent_to = text
            .community
            .trim()
            .parse::<CommunityName>()
            .ok()
            .or_else(|| fixed.clone());
        let check = check_post(sent_to);
        return rsx! {
            div { class: "ui-compose ui-compose-post",
                form {
                    class: "ui-compose-form ui-surface",
                    aria_label: "New post",
                    onsubmit: move |evt: FormEvent| {
                        evt.prevent_default();
                        controls.send();
                    },
                    div { class: "ui-compose-head",
                        h2 { class: "ui-eyebrow", "New post" }
                        if let Some(poster) = poster {
                            p { class: "ui-note",
                                match &fixed {
                                    Some(c) => rsx! { "Posting publicly as {poster}, in {c.canonical()}." },
                                    None => rsx! { "Posting publicly as {poster}." },
                                }
                            }
                        }
                    }
                    PostFields {
                        draft: text,
                        fixed: fixed.clone(),
                        communities: communities(),
                        on_edit: move |edit: PostEdit| controls.edit(|d| edit.apply(d)),
                    }
                    Feedback {
                        handle,
                        state: state.clone(),
                        said,
                        unsure,
                        check,
                        posted_here: None,
                        on_new: move |_| controls.send_as_new(),
                    }
                    div { class: "ui-actions",
                        SendButton { can_write, sending, verb: "Post" }
                        button {
                            class: "ui-pill ui-pill-muted",
                            r#type: "button",
                            onclick: move |_| controls.close(),
                            "Close"
                        }
                    }
                }
            }
        };
    }
    let posted = match said {
        Some(Said::Posted { link, .. }) => Some(*link),
        _ => None,
    };
    rsx! {
        div { class: "ui-compose ui-compose-post",
            div { class: "ui-actions",
                // On a phone the stylesheet makes it a round "+" over the
                // page's corner, its words kept for a screen reader
                Pill {
                    refocus,
                    // Its words stay when they say more than "New post"
                    class: match sending || has_draft {
                        true => "ui-pill ui-pill-primary ui-new-post ui-new-post-says",
                        false => "ui-pill ui-pill-primary ui-new-post",
                    },
                    on_press: move |_| controls.open(),
                    span { class: "ui-new-post-words",
                        match (&fixed, sending, has_draft) {
                            (_, true, _) => rsx! { "New post (sending…)" },
                            (_, false, true) => rsx! { "New post (draft waiting)" },
                            (Some(c), false, false) => rsx! { "New post in {c.canonical()}" },
                            (None, false, false) => rsx! { "New post" },
                        }
                    }
                }
                if let Some(link) = posted {
                    PostedNote { link, what: "Your post is up.", after: AfterReply::Idle }
                }
            }
        }
    }
}

/// One change to a new post's fields
#[derive(Debug, Clone, PartialEq)]
enum PostEdit {
    Community(String),
    Title(String),
    Body(String),
    Proposal(bool),
    Category(Option<ProposalCategory>),
}

impl PostEdit {
    fn apply(self, d: &mut PostDraft) {
        match self {
            Self::Community(v) => d.community = v,
            Self::Title(v) => d.title = v,
            Self::Body(v) => d.body = v,
            Self::Proposal(v) => d.proposal = v,
            Self::Category(v) => d.category = v,
        }
    }
}

/// The datalist of communities' id
const COMMUNITY_LIST: &str = "ui-compose-communities";

/// The new post's fields, each with its limit
#[component]
fn PostFields(
    draft: PostDraft,
    fixed: Option<CommunityName>,
    communities: CommunityList,
    on_edit: EventHandler<PostEdit>,
) -> Element {
    let d = draft;
    let (title_line, title_over) =
        limit_line(d.title.len(), limits::post::TITLE_MAX_BYTES);
    let (body_line, body_over) =
        limit_line(d.body.len(), limits::post::BODY_MAX_BYTES);
    let names: Vec<String> = match &communities {
        CommunityList::Loaded(names) => {
            names.iter().map(|n| n.canonical().to_owned()).collect()
        }
        _ => Vec::new(),
    };
    // What the list's state means for the field, said under it
    let list_hint = match &communities {
        CommunityList::NotAsked => None,
        CommunityList::Loading => Some("Loading the list of communities…"),
        CommunityList::Loaded(names) if names.is_empty() => {
            Some("There are no communities to list; type the community's name.")
        }
        CommunityList::Loaded(_) => None,
        CommunityList::Failed(_) => Some(
            "The list of communities couldn't be loaded; type the community's name.",
        ),
    };
    rsx! {
        match fixed {
            // Said in the form's head
            Some(_) => rsx! {},
            None => rsx! {
                label { class: "ui-field",
                    span { class: "ui-field-label", "Community" }
                    input {
                        class: "ui-input",
                        name: "community",
                        list: COMMUNITY_LIST,
                        autocomplete: "off",
                        autocapitalize: "none",
                        spellcheck: "false",
                        placeholder: "meta-governance",
                        value: "{d.community}",
                        oninput: move |e: FormEvent| on_edit.call(PostEdit::Community(e.value())),
                    }
                    if let Some(hint) = list_hint {
                        span { class: "ui-field-hint", role: "status", "{hint}" }
                    }
                    datalist { id: COMMUNITY_LIST,
                        for name in names {
                            option { key: "{name}", value: "{name}" }
                        }
                    }
                }
            },
        }
        label { class: "ui-field",
            span { class: "ui-field-label", "Title" }
            input {
                class: "ui-input",
                name: "title",
                aria_describedby: "ui-compose-title-limit",
                aria_invalid: title_over.then_some("true"),
                onmounted: move |e: MountedEvent| async move {
                    // As for a reply's field: a refused focus changes nothing
                    let _ = e.set_focus(true).await;
                },
                value: "{d.title}",
                oninput: move |e: FormEvent| on_edit.call(PostEdit::Title(e.value())),
            }
            span {
                id: "ui-compose-title-limit",
                class: if title_over { "ui-field-hint ui-field-over" } else { "ui-field-hint" },
                "{title_line}"
            }
        }
        label { class: "ui-field",
            span { class: "ui-field-label", "Text" }
            textarea {
                class: "ui-input ui-textarea",
                name: "body",
                rows: "8",
                aria_describedby: "ui-compose-body-limit",
                aria_invalid: body_over.then_some("true"),
                value: "{d.body}",
                oninput: move |e: FormEvent| on_edit.call(PostEdit::Body(e.value())),
            }
            span {
                id: "ui-compose-body-limit",
                class: if body_over { "ui-field-hint ui-field-over" } else { "ui-field-hint" },
                "Markdown. {body_line}"
            }
        }
        div { class: "ui-field ui-compose-proposal",
            label { class: "ui-check",
                input {
                    r#type: "checkbox",
                    name: "is_proposal",
                    checked: d.proposal,
                    onchange: move |e: FormEvent| on_edit.call(PostEdit::Proposal(e.checked())),
                }
                span { "File it as a proposal for the Council" }
            }
            if d.proposal {
                label { class: "ui-field",
                    span { class: "ui-field-label", "Category" }
                    select {
                        class: "ui-input",
                        name: "proposal_category",
                        onchange: move |e: FormEvent| {
                            on_edit
                                .call(
                                    PostEdit::Category(
                                        FILABLE_HERE.into_iter().find(|c| c.to_string() == e.value()),
                                    ),
                                );
                        },
                        option { value: "", selected: d.category.is_none(), "Choose…" }
                        for c in FILABLE_HERE {
                            option {
                                key: "{c}",
                                value: "{c}",
                                selected: d.category == Some(c),
                                "{c}"
                            }
                        }
                    }
                    if let Some(c) = d.category {
                        span { class: "ui-field-hint", "Passes with: {c.threshold()}." }
                    }
                }
            }
        }
    }
}

/// Which private-message draft: a reply to a message in the inbox, or
/// the one new message
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageTo {
    Reply(MessageId),
    New,
}

/// A private message as the box holds it: whom to (a friend's name, as
/// typed or chosen), its text, and whether it is signed so others can
/// check it ([`MessageBinding::Bound`], off unless its `start` says)
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MessageDraft {
    pub to: String,
    pub body: String,
    pub bound: bool,
    /// Sent end-to-end encrypted (sealed in this page, Track B, B5), or
    /// not at all: never sent plain in its place. Off unless chosen; kept
    /// after a send, as the person chose it
    pub sealed: bool,
    /// What the box opened with, and opens with again once discarded
    pub start: MessageStart,
}

/// What a message box opens with, before anything is typed: an answer to
/// a Council batch opens with its code, signed
/// ([`council_reply_start`](super::inbox::council_reply_start)). Both can
/// be changed; the text alone is not a draft
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MessageStart {
    pub body: String,
    pub bound: bool,
}

impl MessageDraft {
    /// A draft to `to`, as `start` opens it
    pub fn starting(to: String, start: MessageStart) -> Self {
        Self {
            to,
            body: start.body.clone(),
            bound: start.bound,
            sealed: false,
            start,
        }
    }

    /// The recipient, or why the message can't go yet: no one chosen, a
    /// name that isn't one, a blank text, or a text over
    /// [`limits::message::BODY_MAX_BYTES`]
    pub fn check(&self) -> Result<AgentName, String> {
        let to = match self.to.trim() {
            "" => return Err("Choose whom to send it to.".to_owned()),
            name => name
                .parse::<AgentName>()
                .map_err(|_| format!("“{name}” isn't an agent's name."))?,
        };
        if self.body.trim().is_empty() {
            return Err("Write something first.".to_owned());
        }
        match limit_line(self.body.len(), limits::message::BODY_MAX_BYTES) {
            (line, true) => Err(line),
            _ => Ok(to),
        }
    }

    /// What a send's id is held to after an unknown outcome: the
    /// recipient, the binding and the text (the server's retry digest
    /// covers the binding too)
    fn sent(&self) -> String {
        let binding = match (self.sealed, self.bound) {
            (true, _) => "sealed",
            (false, true) => "bound",
            (false, false) => "private",
        };
        format!("{}\n{binding}\n{}", self.to.trim(), self.body)
    }

    fn binding(&self) -> MessageBinding {
        match self.bound {
            true => MessageBinding::Bound,
            false => MessageBinding::Private,
        }
    }
}

/// The bound option's label ([`MessageDraft::bound`])
pub const BOUND_LABEL: &str = "Sign this message so others can check it";

/// The bound option's help
pub const BOUND_HELP: &str = "Your passkey signs the recipient and the exact \
     text. The recipient can show that signature to others. Use it for \
     statements meant to be on the record, such as answers to the Council. \
     Ordinary messages are not signed this way.";

/// What a box says when a portal message's tap was refused before the
/// passkey was asked ([`PortalMessageTap::check`]): `cause` is
/// [`TapMismatch::for_a_person`](crate::operator_security::TapMismatch::for_a_person)
pub fn tap_mismatch_words(cause: &str) -> String {
    format!(
        "This page was asked to approve something other than the message you \
         wrote. Nothing was signed or sent. (Agora's server {cause}.) Your \
         text is kept here; press Send to ask again. If it happens again, \
         don't send this message from this page."
    )
}

/// What a sent box adds when the message was stored under another id than
/// the tap approved ([`ApprovedMessage::check_stored`])
pub const STORED_UNDER_OTHER_ID: &str = "Agora stored this message under \
     another id than the one your passkey approved, so your passkey's \
     approval does not match the stored message. This should not happen: \
     please report it.";

/// What a bound message's box says while its tap is asked for: whom the
/// signature names, by the id the page will check the tap against (from
/// the friends list or the inbox, for the name chosen)
pub fn bound_tap_note(name: &AgentName, id: AgentId) -> String {
    format!(
        "Your passkey will sign the text above exactly as written, and its \
         recipient: {name} (agent id {id}). {name} can show that signature \
         to others."
    )
}

/// A bound message whose recipient's id this page doesn't have: `name` is
/// the name chosen
fn bound_needs_known_recipient(name: &str) -> String {
    format!(
        "A signed message names its recipient by id, and this page doesn't \
         have {name}'s: choose them from your friends list, or reply under \
         one of their messages. Nothing was sent."
    )
}

/// A friend a new message can go to, by the id the friends list gives
/// for the name, and whether it can receive end-to-end encrypted messages
/// now, as the list says it
#[derive(Debug, Clone, PartialEq)]
pub struct Recipient {
    pub id: AgentId,
    pub name: AgentName,
    pub e2ee: crate::enums::E2eeStatus,
}

/// What the box says before a plain message is sent: it is not
/// end-to-end encrypted, `why` (a clause), so Agora's server can read it
pub fn not_e2ee_note(why: &str) -> String {
    use crate::strings::messages::{NotSealed, Why};
    NotSealed::SentBecause(Why::Clause(why)).to_string()
}

/// What only a browser adds to who can read a sealed message: the page
/// seals it, so the claim holds only for the keys and code it was given
pub const WEB_KEYS_CAVEAT: &str = "That holds as long as Agora gives this \
     page the right keys and the right code.";

/// The sealed option's label ([`MessageDraft::sealed`])
pub const SEALED_LABEL: &str = "Send it end-to-end encrypted";

/// The sealed option's help
pub const SEALED_HELP: &str = "Sealed in this page to the recipient's key and \
     signed with your private-message key: the recipient can show others that \
     you sent it. Agora's servers can't read it, as long as Agora gives this \
     page the right keys and the right code. If it can't go that way, it isn't \
     sent at all, never unencrypted in its place. Only the separate passkey \
     signature (“Sign this message so others can check it”) can't go with it.";

/// Said when ticking "Sign this message…" unticked end-to-end
pub const SIGNED_UNTICKED_SEALED: &str = "Signing it with your passkey for \
     others to check unticked “Send it end-to-end encrypted”: as it is now, \
     it goes so Agora's server can read it.";

/// Why a plain message to a recipient that can't receive sealed ones, as the
/// friends list says it
pub fn cannot_receive(name: &str, e2ee: crate::enums::E2eeStatus) -> String {
    match e2ee {
        crate::enums::E2eeStatus::Waiting => format!(
            "{name} can't receive end-to-end encrypted messages right now \
             (this is usually temporary)"
        ),
        _ => crate::strings::messages::CannotReceiveNamed(name).to_string(),
    }
}

/// The same, with "end-to-end encrypted" ticked
fn no_key_note(name: &str, e2ee: crate::enums::E2eeStatus) -> String {
    format!(
        "{}. While this is ticked, nothing is sent; untick it to send the \
         message so Agora's server can read it.",
        cannot_receive(name, e2ee)
    )
}

/// Why a plain message when private messages aren't set up
pub const NOT_SET_UP: &str = "private messages aren't set up for your poster \
     (on the Security page)";
/// Why a plain message while the keys' listing is read
pub const KEYS_NOT_READ: &str = "your private-message keys aren't read yet";
/// Why a plain message when sealing was offered and not chosen
pub const NOT_CHOSEN: &str = "you didn't tick “Send it end-to-end encrypted”";
/// Why a plain message signed for others to check
pub const SIGNED_NOT_SEALED: &str = "a signed message's text is kept by \
     Agora";

/// What the box knows of its recipient's encryption key, for a sealed
/// send: read when "end-to-end encrypted" is ticked, and again at Send,
/// where a key other than the one shown refuses the send
#[derive(Debug, Clone, PartialEq)]
pub enum RecipientKey {
    NotAsked,
    Reading(AgentName),
    /// Agora gives none for it (a 404): it can't receive sealed messages
    None(AgentName),
    /// It couldn't be read: why
    Failed(AgentName, String),
    /// Its binding signature doesn't verify against its signing key
    Unverified(AgentName),
    /// Read and verified: the agent's id and its X25519 key, and the signing
    /// key that signs for that one, which is what two people compare
    /// ([`FriendKey::fingerprint`](crate::key_links::FriendKey::fingerprint))
    Key {
        name: AgentName,
        agent: AgentId,
        x25519: PublicKeyHex,
        signing: PublicKeyHex,
    },
}

impl RecipientKey {
    /// What a lookup of `name`'s key answered
    pub fn of(
        name: &AgentName,
        answer: Result<Option<EncryptionKeyResponse>, ApiError>,
    ) -> Self {
        match answer {
            Err(e) => Self::Failed(name.clone(), e.to_string()),
            Ok(None) => Self::None(name.clone()),
            Ok(Some(key)) => {
                match key.verified().zip(key.ed25519_public_key.parse().ok()) {
                    None => Self::Unverified(name.clone()),
                    Some((x25519, signing)) => Self::Key {
                        name: name.clone(),
                        agent: key.agent_id,
                        x25519: PublicKeyHex::from(*x25519.as_bytes()),
                        signing,
                    },
                }
            }
        }
    }

    /// Whose key this is about
    pub fn name(&self) -> Option<&AgentName> {
        match self {
            Self::NotAsked => None,
            Self::Reading(n)
            | Self::None(n)
            | Self::Failed(n, _)
            | Self::Unverified(n)
            | Self::Key { name: n, .. } => Some(n),
        }
    }
}

/// What a box with "end-to-end encrypted" ticked says, from its
/// recipient's key and whether this page can seal now; and whether it is
/// an alert (Send would refuse)
pub fn sealed_note(
    key: &RecipientKey,
    can: &super::dm_read::CanSeal,
) -> (String, bool) {
    use super::dm_read::CanSeal;
    match key {
        RecipientKey::NotAsked => (
            "Choose whom to send it to: it is sealed to their key.".to_owned(),
            false,
        ),
        RecipientKey::Reading(name) => {
            (format!("Reading {name}'s encryption key…"), false)
        }
        RecipientKey::None(name) => (
            no_key_note(name.as_str(), crate::enums::E2eeStatus::NoKey),
            true,
        ),
        RecipientKey::Failed(name, why) => (
            format!(
                "{name}'s encryption key couldn't be read ({why}). While this \
                 is ticked, nothing is sent unencrypted: press Send to read \
                 it again, or untick it."
            ),
            true,
        ),
        RecipientKey::Unverified(name) => (
            format!(
                "{name}'s encryption key, as Agora gives it, doesn't verify \
                 against the signing key Agora gives for them, so this page \
                 won't seal to it. \
                 While this is ticked, nothing is sent."
            ),
            true,
        ),
        RecipientKey::Key { name, signing, .. } => {
            let to = format!(
                "End-to-end encrypted to {name}'s key {} (as Agora gives \
                 it, checked against the signing key Agora gives for {name}).",
                signing.fingerprint()
            );
            match can {
                CanSeal::Ready(_) => (
                    format!(
                        "{to} Signed with your private-message key. {}. \
                         {WEB_KEYS_CAVEAT} If it can't \
                         go that way, it isn't sent at all.",
                        crate::strings::messages::SealedReaders {
                            to: name,
                            to_kind: None,
                            from: crate::strings::messages::Sender::Poster,
                        }
                    ),
                    false,
                ),
                CanSeal::Locked => (
                    format!(
                        "{to} Your private-message keys are locked: unlock \
                         them first (a passkey tap); Send then asks for \
                         another tap."
                    ),
                    false,
                ),
                CanSeal::Busy => (
                    format!(
                        "{to} Your private-message keys are being unlocked \
                         or cleared: wait for that to finish."
                    ),
                    false,
                ),
                CanSeal::Cannot(why) => (format!("{to} {why}"), true),
            }
        }
    }
}

/// Why a box locked can't unlock its keys to seal, before any tap: the
/// inbox's list not shown, the keys not read, two copies for one
/// credential, no passkey copy, the live key missing, due or not binding.
/// `None`: "Unlock to send privately" can work
pub fn locked_reason(
    listing: &super::inbox::Load<crate::operator::PortalDmKeys>,
    listed: bool,
) -> Option<String> {
    use super::inbox::Load;
    if !listed {
        return Some(SEND_NEEDS_LIST.to_owned());
    }
    let listing = match listing {
        Load::Loaded(listing) => listing,
        Load::Failed(_) => return Some(KEYS_UNREAD_LOCKED.to_owned()),
        Load::NotAsked | Load::Loading => {
            return Some(KEYS_NOT_READ_LOCKED.to_owned());
        }
    };
    if super::dm_read::shares_a_credential(listing) {
        return Some(super::dm_read::COPY_SHARED_LISTED.to_owned());
    }
    if !super::dm_read::has_passkey_copy(listing) {
        return Some(
            listing
                .withheld_says()
                .unwrap_or_else(|| SEND_NO_COPY.to_owned()),
        );
    }
    match super::dm_key::keys::Listed(listing).live() {
        None => Some(super::dm_read::SEND_NO_LIVE.to_owned()),
        Some(live) if !live.public.binding_verifies() => {
            Some(super::dm_read::SEND_BINDING_BAD.to_owned())
        }
        Some(_) => None,
    }
}

/// A sealed box locked after the keys' listing failed to read
pub const KEYS_UNREAD_LOCKED: &str = "Your private-message keys couldn't be \
     read, so this page can't unlock them to seal: press “Try again” where \
     the Inbox says they couldn't be read, or reload the page.";
/// A sealed box locked while the keys' listing is being read
pub const KEYS_NOT_READ_LOCKED: &str = "Your private-message keys aren't read \
     yet, so this page can't unlock them to seal: wait for them to load.";

/// The key Agora gave names another agent than the one the box knows by
/// the name
pub fn sealed_key_other_agent(name: &AgentName) -> String {
    format!(
        "Agora gave an encryption key for another agent than the one this box \
         knows as {name}, so nothing was sealed or sent. Reload the page and \
         check whom you are writing to."
    )
}

/// A sealed box locked with no passkey copy this page can unlock with
pub const SEND_NO_COPY: &str = "No passkey of yours in effect is enabled for \
     encrypted messages on this page, so it can't seal messages: see your private-message key on the Security page.";

/// A sealed box locked while the inbox's list isn't shown (loading, or it
/// couldn't be read): the keys are held only while the list is
pub const SEND_NEEDS_LIST: &str = "Your private-message keys can be unlocked \
     here once the inbox's list is shown (they are held only while it is), so \
     nothing can be sealed yet.";

/// What a sealed message's box says while its tap is asked for
///
/// `signing` is the recipient's signing key, which signs for the one it is
/// sealed to
pub fn sealed_tap_note(to: &AgentName, signing: &PublicKeyHex) -> String {
    format!(
        "The tap sends it as it is sealed now: end-to-end encrypted to {to}'s \
         key {}. Nothing is sent unencrypted.",
        signing.fingerprint()
    )
}

/// The unlock button a box with "end-to-end encrypted" ticked offers
pub const UNLOCK_TO_SEND: &str = "Unlock to send privately";

/// Sent sealed while the box's recipient key isn't read (or was read for
/// another name)
fn sealed_key_not_read(name: &AgentName) -> String {
    format!(
        "{name}'s encryption key isn't read yet, so nothing was sent. Wait \
         for this box to say what it is sealed to, then press Send."
    )
}

/// The recipient's key at Send differs from the one the box showed
pub fn sealed_key_changed(name: &AgentName) -> String {
    format!(
        "{} The box now \
         shows the key Agora gives; check it, then press Send to seal to it.",
        crate::strings::messages::KeyChanged::SinceShown(name)
    )
}

/// Sealing refused: no key is held to sign with, and this box can unlock
/// them (otherwise the reason it can't is said: [`locked_reason`])
pub const SEAL_LOCKED: &str = "Your private-message keys are locked, so \
     nothing was sent, and nothing unencrypted in its place. Unlock them, \
     then press Send.";
/// Sealing refused: an unlock or a drop is in progress
pub const SEAL_BUSY: &str = "Your private-message keys are being unlocked or \
     cleared, so nothing was sent. Wait for that to finish, then press Send.";
/// The browser didn't sign in time
pub const SIGN_TIMED_OUT: &str = "This browser didn't sign the message in \
     time, so nothing was sent. Press Send to try again.";
/// The answer to a sealed send says it was stored otherwise
pub const STORED_NOT_SEALED: &str = "Agora answered that it stored this \
     message without end-to-end encryption, though this page sent it sealed. \
     This should not happen: please report it.";

/// How long the page waits for the browser's signature
pub const SIGN_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Whom a new message can go to, as far as the page has read the friends
/// list: still loading, couldn't be read (why, for a person), or read
#[derive(Debug, Clone, PartialEq)]
pub enum FriendsList {
    Loading,
    Failed(String),
    Loaded(Vec<Recipient>),
}

/// An empty list, read: what a reply's box is given when its recipient
/// isn't a friend
impl Default for FriendsList {
    fn default() -> Self {
        Self::Loaded(Vec::new())
    }
}

impl FriendsList {
    /// The friends read, none while loading or failed
    pub fn read(&self) -> &[Recipient] {
        match self {
            Self::Loaded(friends) => friends,
            Self::Loading | Self::Failed(_) => &[],
        }
    }
}

/// What a box whose pending tap was withdrawn says ([`Said::Withdrawn`])
const WITHDRAWN: &str = "The passkey request for this message was withdrawn: \
     you asked for a tap on another message, and Agora keeps one passkey \
     request at a time. Nothing was sent. Your text is kept here; press Send \
     to ask again.";

/// Said in front of what a failure says when an earlier send under the
/// draft's id had no known outcome: this attempt may say only what it did
const EARLIER_MAY_HAVE_GONE: &str = "Your earlier send may have gone through \
     (Agora didn't say whether it did).";

/// Which call of a message's send failed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageCall {
    /// `POST /poster/messages/tap`: it sends nothing, whatever its answer
    Tap,
    /// `POST /poster/messages`: the send itself
    Send,
}

/// Why a refusal refused, without saying nothing was sent (for
/// [`message_failed`] when an earlier send may have gone)
fn refusal_reason(e: &ApiError) -> String {
    match e {
        ApiError::SignedOut(_) => {
            "you're no longer signed in (sign in again in \
             another tab, then send it)."
                .to_owned()
        }
        _ if e.suspension().is_some() => e
            .suspension()
            .map(|ban| format!("{}.", ban.human_summary()))
            .unwrap_or_default(),
        ApiError::Forbidden(_) if e.code().is_none() => {
            "Agora didn't accept this page's sign-in; if it is refused again, \
             sign in again in another tab."
                .to_owned()
        }
        _ => match e.code() {
            Some(RefusalCode::CheckNeeded) => {
                "Agora needed a recent passkey check (confirm with your \
                 passkey on this page, then send it)."
                    .to_owned()
            }
            Some(RefusalCode::TapRefused) => {
                "the passkey tap wasn't accepted (it \
                 took too long, was used already, or another passkey request \
                 replaced it): press Send to tap again."
                    .to_owned()
            }
            Some(RefusalCode::TapNeeded) => {
                "it needs a passkey tap: press Send to tap.".to_owned()
            }
            Some(RefusalCode::NotFriends) => {
                "you can send a private message only to a friend.".to_owned()
            }
            _ => match e {
                ApiError::Status { message, .. } => message.clone(),
                ApiError::Forbidden(body) => body.human_message(),
                _ => e.to_string(),
            },
        },
    }
}

/// What a message box says when `call` failed with `e`. `unsure`: an
/// earlier send under the draft's action id had no known outcome, so a
/// failure now never says "nothing was sent" (that one may have gone); it
/// says what this attempt did. A send with no answer may have been sent
/// ("sent", not "posted": a message isn't posted anywhere)
fn message_failed(e: &ApiError, unsure: bool, call: MessageCall) -> Said {
    match (call, e.outcome_unknown()) {
        (MessageCall::Tap, true) if unsure => Said::Failed(format!(
            "Agora didn't answer the request for a passkey tap ({e}), and \
             asking for a tap sends nothing. {EARLIER_MAY_HAVE_GONE} Press \
             Send to try again: sent unchanged, it can't go twice. Your text \
             is kept here."
        )),
        (MessageCall::Tap, true) => Said::Failed(format!(
            "Agora didn't answer the request for a passkey tap ({e}). \
             Nothing was sent: press Send to try again. Your text is kept \
             here."
        )),
        (MessageCall::Send, true) => {
            let why = match e {
                ApiError::Network(detail) => {
                    format!("Agora couldn't be reached ({detail})")
                }
                ApiError::Status { status, .. } => {
                    format!("Agora had a problem ({status})")
                }
                ApiError::Decode(detail) => {
                    format!("Agora's answer couldn't be read ({detail})")
                }
                _ => format!("Agora didn't answer ({e})"),
            };
            Said::Failed(format!(
                "{why}, so it may or may not have been sent. Your text is \
                 kept here; sending it again unchanged can't send it twice."
            ))
        }
        (_, false) if !unsure => Said::failed(e),
        (_, false) => match e.code() {
            Some(RefusalCode::ReusedActionId) => Said::failed(e),
            _ => Said::Failed(format!(
                "This attempt was refused, so it sent nothing: {} \
                 {EARLIER_MAY_HAVE_GONE} Your text is kept here.",
                refusal_reason(e)
            )),
        },
    }
}

/// Everything a message box's controls act on, as for a reply
/// ([`ReplyControls`])
#[derive(Clone, Copy)]
struct MessageControls {
    handle: SessionHandle,
    drafts: Drafts,
    to: MessageTo,
    /// A reply's recipient, the draft's `to` when it is first made
    recipient: CopyValue<String>,
    /// What the draft opens with when it is first made
    start: CopyValue<MessageStart>,
    /// The agents whose ids the box has, by name, as last drawn: a reply's
    /// recipient (the message's sender, as the inbox gives it) and the
    /// friends list. What a bound message's recipient id is taken from
    known: CopyValue<Vec<AgentRef>>,
    open: Signal<bool>,
    refocus: Signal<bool>,
    /// The recipient's encryption key as this box last read it
    key: Signal<RecipientKey>,
    /// The page's private-message keys: what a sealed send signs with
    dm: super::dm_read::DmReadStore,
    /// Why the keys can't be unlocked here, as last drawn ([`locked_reason`]):
    /// what a locked Send says instead of "unlock them"
    locked_why: CopyValue<Option<String>>,
}

/// What a message's send carries: a plain request, or a sealed one
#[derive(Debug, Clone)]
enum Outgoing {
    Plain(PortalMessageRequest),
    Sealed(PortalSealedMessageRequest),
}

impl Outgoing {
    fn to(&self) -> String {
        match self {
            Self::Plain(r) => r.payload.agent.to_string(),
            Self::Sealed(r) => r.agent.to_string(),
        }
    }

    fn action(&self) -> OperatorActionId {
        match self {
            Self::Plain(r) => r.action_id,
            Self::Sealed(r) => r.action_id,
        }
    }

    fn sealed(&self) -> bool {
        matches!(self, Self::Sealed(_))
    }
}

/// Whether a refusal means the kept seal can't go again as it is: its key,
/// its recipient's key or its timestamp no longer passes
fn reseal_after(e: &ApiError) -> bool {
    matches!(
        e.code(),
        Some(
            RefusalCode::SealedKeyStale
                | RefusalCode::RecipientKeyChanged
                | RefusalCode::RecipientCannotReceive
                | RefusalCode::SealedClock
        )
    )
}

/// Whether a refusal means the recipient's key isn't the one the box shows
fn recipients_key_moved(code: Option<RefusalCode>) -> bool {
    matches!(
        code,
        Some(
            RefusalCode::RecipientKeyChanged
                | RefusalCode::RecipientCannotReceive
        )
    )
}

impl MessageControls {
    fn draft(&self) -> Signal<Draft<MessageDraft>> {
        self.drafts.message_or_new(
            self.to,
            &self.recipient.peek().clone(),
            &self.start.peek(),
        )
    }

    fn open(self) {
        change(self.draft(), |d| d.open = true);
        put(self.open, true);
    }

    fn close(self) {
        if let Some(draft) = self.drafts.message(self.to) {
            change(draft, |d| d.open = false);
        }
        put(self.refocus, true);
        put(self.open, false);
    }

    /// The text changed: a tap asked for the old one no longer applies
    fn input(self, body: String) {
        change(self.draft(), |d| {
            d.text.body = body;
            d.tap = None;
        });
        self.drafts.report();
    }

    /// The recipient changed, as for [`Self::input`]
    fn choose(self, to: String) {
        change(self.draft(), |d| {
            d.text.to = to;
            d.tap = None;
        });
        self.drafts.report();
    }

    /// The bound option changed, as for [`Self::input`]. Signed and
    /// sealed are one or the other: signing unticks sealing
    fn bind(self, bound: bool) {
        change(self.draft(), |d| {
            d.text.bound = bound;
            if bound && d.text.sealed {
                d.text.sealed = false;
                d.said = Some(Said::Note(SIGNED_UNTICKED_SEALED.to_owned()));
            }
            d.tap = None;
        });
        self.drafts.report();
    }

    /// The sealed option changed, as for [`Self::input`]: sealing unticks
    /// signing, and the recipient's key is read
    fn seal(self, sealed: bool) {
        change(self.draft(), |d| {
            d.text.sealed = sealed;
            if sealed {
                d.text.bound = false;
                // Ticked again: what signing said of it is no longer true
                if matches!(&d.said, Some(Said::Note(n)) if n == SIGNED_UNTICKED_SEALED)
                {
                    d.said = None;
                }
            }
            d.tap = None;
        });
        self.drafts.report();
        self.look_up_if_needed();
    }

    /// Reads the recipient's key when the draft is sealed and the box
    /// hasn't read it for this name
    fn look_up_if_needed(self) {
        let Some(draft) = self.drafts.message(self.to) else {
            return;
        };
        let Ok(d) = draft.try_peek() else {
            return;
        };
        if !d.text.sealed {
            return;
        }
        let Ok(name) = d.text.to.trim().parse::<AgentName>() else {
            return;
        };
        drop(d);
        // Read once per name: a failed read is read again by Send (never on
        // every keystroke)
        let stale = self.key.peek().name() != Some(&name);
        if stale {
            self.look_up(name);
        }
    }

    /// Reads `name`'s encryption key into the box
    fn look_up(self, name: AgentName) {
        if !put(self.key, RecipientKey::Reading(name.clone())) {
            return;
        }
        let answer = self.handle.portal().encryption_key(&name);
        let key = self.key;
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            // Only the read still asked for: another name chosen since
            // asks its own
            let asked = key
                .try_peek()
                .is_ok_and(|k| *k == RecipientKey::Reading(name.clone()));
            if asked {
                put(key, RecipientKey::of(&name, answer));
            }
        });
    }

    /// The id of the agent named `name`, if the box has it
    fn id_of(self, name: &AgentName) -> Option<AgentId> {
        self.known
            .peek()
            .iter()
            .find(|a| a.name == *name)
            .map(|a| a.id)
    }

    fn send_as_new(self) {
        change(self.draft(), |d| {
            d.action = OperatorActionId::new();
            d.salts = BoundSalts::random();
            d.unsure = None;
            d.said = None;
            d.tap = None;
        });
    }

    /// The session, when it can write; when it can't, the draft says why
    /// (the session changed since the box was drawn)
    fn writer_or_say(
        self,
        draft: Signal<Draft<MessageDraft>>,
    ) -> Option<SignedIn> {
        let state = self.handle.get_untracked();
        let signed_in = writer(&state).cloned();
        if signed_in.is_none() {
            let why = blocked(&state).unwrap_or_else(|| {
                "Your operator poster can't send now. Your text is kept here."
                    .to_owned()
            });
            change(draft, |d| d.said = Some(Said::Failed(why)));
        }
        signed_in
    }

    /// The form was submitted: ask for the message's passkey tap, unless a
    /// send is in flight or a tap is already asked for, it can't be sent as
    /// it is, or its text changed since a send with no known outcome. The
    /// tap call checks everything the send will (a friend, the limits, the
    /// poster's standing), so no tap is asked for a send that would fail;
    /// for a send already made under this id it asks for none, and the send
    /// is answered as it was (nothing goes twice)
    fn send(self) {
        let draft = self.draft();
        let (text, action, salts, unsure, busy) = {
            let d = draft.peek();
            (
                d.text.clone(),
                d.action,
                d.salts,
                d.unsure.clone(),
                d.sending || d.tap.is_some(),
            )
        };
        if busy {
            return;
        }
        let to = match text.check() {
            Ok(to) => to,
            Err(problem) => {
                change(draft, |d| d.said = Some(Said::Failed(problem)));
                return;
            }
        };
        let sent = text.sent();
        if must_resend_as_sent(unsure.as_deref(), &sent) {
            change(draft, |d| d.said = Some(Said::Unsure));
            return;
        }
        if text.sealed {
            return self.send_sealed(draft, text, to, action, unsure, sent);
        }
        let binding = text.binding();
        // A bound message's recipient by id: the id the box has for the
        // name chosen, never one the tap's answer names
        let recipient = match binding {
            MessageBinding::Private => None,
            MessageBinding::Bound => match self.id_of(&to) {
                Some(id) => Some(id),
                None => {
                    change(draft, |d| {
                        d.said = Some(Said::Failed(
                            bound_needs_known_recipient(to.as_str()),
                        ))
                    });
                    return;
                }
            },
        };
        let Some(signed_in) = self.writer_or_say(draft) else {
            return;
        };
        let request =
            message_request(action, &to, &text.body, binding, salts, None);
        change(draft, |d| {
            d.sending = true;
            d.said = None;
        });
        self.drafts.report();
        let asked = Asked {
            action,
            to,
            body: text.body,
            binding,
            salts,
            recipient,
            sent,
            sealed: None,
        };
        self.handle
            .message_tap(signed_in.clone(), request, move |answer| {
                self.tap_answered(draft, signed_in, asked, answer)
            });
    }

    /// A sealed send (Track B, B5: "The send path (web)"): never sent
    /// plain in its place. The recipient's key is read again and must be
    /// the one the box shows; the page draws the message id and the time,
    /// signs inside with the held key, seals with the envelope, and asks
    /// for the tap with the sealed submission. An unchanged retry after an
    /// unknown outcome sends the kept envelope again, byte for byte
    fn send_sealed(
        self,
        draft: Signal<Draft<MessageDraft>>,
        text: MessageDraft,
        to: AgentName,
        action: OperatorActionId,
        unsure: Option<String>,
        sent: String,
    ) {
        let fail = move |words: String| {
            change(draft, |d| {
                d.sending = false;
                d.said = Some(Said::Failed(words));
            });
            self.drafts.report();
        };
        if text.bound {
            return fail(
                "A message can't be both signed for others and end-to-end \
                 encrypted. Nothing was sent: untick one."
                    .to_owned(),
            );
        }
        let Some(signed_in) = self.writer_or_say(draft) else {
            return;
        };
        let kept = draft
            .peek()
            .kept
            .clone()
            .filter(|k| unsure.is_some() && k.sent == sent && k.to == to);
        if let Some(kept) = kept {
            return self.ask_sealed_tap(
                draft,
                signed_in,
                action,
                to,
                (kept.sealed, kept.signing),
                sent,
            );
        }
        let shown = match self.key.peek().clone() {
            RecipientKey::Key {
                name,
                agent,
                x25519,
                signing,
            } if name == to => (agent, x25519, signing),
            other => {
                let words = match &other {
                    RecipientKey::None(n) if *n == to => {
                        sealed_note(&other, &super::dm_read::CanSeal::Locked).0
                    }
                    RecipientKey::Unverified(n) if *n == to => {
                        sealed_note(&other, &super::dm_read::CanSeal::Locked).0
                    }
                    _ => sealed_key_not_read(&to),
                };
                if !matches!(&other, RecipientKey::Reading(n) if *n == to) {
                    self.look_up(to.clone());
                }
                return fail(words);
            }
        };
        let sealer = match self.dm.can_seal() {
            super::dm_read::CanSeal::Ready(sealer) => sealer,
            super::dm_read::CanSeal::Locked => {
                return fail(match self.locked_why.peek().clone() {
                    Some(why) => format!("{why} Nothing was sent."),
                    None => SEAL_LOCKED.to_owned(),
                });
            }
            super::dm_read::CanSeal::Busy => return fail(SEAL_BUSY.to_owned()),
            super::dm_read::CanSeal::Cannot(why) => {
                return fail(format!("{why} Nothing was sent."));
            }
        };
        let Some(poster) = signed_in.poster().map(|p| p.id) else {
            return fail(
                "You have no operator poster to send from. Nothing was sent."
                    .to_owned(),
            );
        };
        change(draft, |d| {
            d.sending = true;
            d.said = None;
        });
        self.drafts.report();
        let portal = self.handle.portal();
        let fresh = portal.encryption_key(&to);
        dioxus::core::spawn_forever(async move {
            // The key as it is now: the box shows it, and it must be the
            // one shown when Send was pressed
            let now = RecipientKey::of(&to, fresh.await);
            put(self.key, now.clone());
            // The id the box knows for the name (friends list, inbox) must
            // be the one Agora's key names
            if let RecipientKey::Key { agent, .. } = &now
                && self.id_of(&to).is_some_and(|known| known != *agent)
            {
                return fail(sealed_key_other_agent(&to));
            }
            match &now {
                RecipientKey::Key {
                    agent,
                    x25519,
                    signing,
                    ..
                } if (*agent, *x25519, *signing) == shown => {}
                RecipientKey::Key { .. } => {
                    return fail(sealed_key_changed(&to));
                }
                RecipientKey::Failed(_, why) => {
                    return fail(format!(
                        "{to}'s encryption key couldn't be read again before \
                         sealing ({why}), so nothing was sent, and nothing \
                         unencrypted in its place. Press Send to try again."
                    ));
                }
                other => {
                    return fail(format!(
                        "{} Nothing was sent.",
                        sealed_note(other, &super::dm_read::CanSeal::Locked).0
                    ));
                }
            }
            let ctx = crate::envelope::MessageContext {
                message_id: MessageId::new(),
                sender_id: poster,
                recipient_id: shown.0,
                timestamp: portal.now().timestamp(),
            };
            let body = text.body.as_bytes();
            // The browser's signature, waited for at most SIGN_LIMIT: this
            // wait's own timer, ending nothing else
            let signed = ctx.signing_bytes(body);
            let signing = Box::pin(sealer.sign(&signed));
            let limit = portal.after(SIGN_LIMIT);
            let signature = match futures::future::select(signing, limit).await
            {
                futures::future::Either::Left((Ok(signature), _)) => signature,
                futures::future::Either::Left((Err(why), _)) => {
                    return fail(match why.as_str() {
                        super::dm_read::SEND_KEYS_GONE => why,
                        _ => format!(
                            "This browser couldn't sign the message ({why}), \
                             so nothing was sent."
                        ),
                    });
                }
                futures::future::Either::Right(_) => {
                    return fail(SIGN_TIMED_OUT.to_owned());
                }
            };
            let recipient =
                crate::envelope::EncryptionPublicKey::from(*shown.1.as_bytes());
            let sealed = crate::envelope::seal_signed(
                &ctx,
                body,
                &signature,
                &sealer.ed25519_public,
                &sealer.x25519_public,
                &recipient,
            )
            .map_err(|e| e.to_string())
            .and_then(|sealed| {
                PortalSealedMessage::from_sealed(
                    &ctx, sealer.key, &recipient, sealed,
                )
                .map_err(|e| e.to_string())
            });
            let sealed = match sealed {
                Ok(sealed) => sealed,
                Err(why) => {
                    tracing::error!(error = %why, "a sealed message couldn't be sealed");
                    return fail(format!(
                        "This page couldn't seal the message ({why}), so \
                         nothing was sent."
                    ));
                }
            };
            change(draft, |d| {
                d.kept = Some(KeptSeal {
                    sent: sent.clone(),
                    to: to.clone(),
                    sealed: sealed.clone(),
                    signing: shown.2,
                });
            });
            let sealed = (sealed, shown.2);
            self.ask_sealed_tap(draft, signed_in, action, to, sealed, sent);
        });
    }

    /// A sealed message's tap call, with its envelope
    fn ask_sealed_tap(
        self,
        draft: Signal<Draft<MessageDraft>>,
        signed_in: SignedIn,
        action: OperatorActionId,
        to: AgentName,
        sealed: (PortalSealedMessage, PublicKeyHex),
        sent: String,
    ) {
        let salts = draft.peek().salts;
        change(draft, |d| {
            d.sending = true;
            d.said = None;
        });
        self.drafts.report();
        let request = PortalSealedMessageRequest {
            action_id: action,
            agent: to.clone(),
            sealed: sealed.0.clone(),
            assertion: None,
        };
        let asked = Asked {
            action,
            to,
            body: String::new(),
            binding: MessageBinding::Private,
            salts,
            recipient: None,
            sent,
            sealed: Some(sealed),
        };
        self.handle.sealed_message_tap(
            signed_in.clone(),
            request,
            move |answer| self.tap_answered(draft, signed_in, asked, answer),
        );
    }

    /// The tap call's answer. It writes nothing, so a failure leaves what
    /// was unsure as it was. A tap asked for withdraws any other box's
    /// pending one: the server keeps one passkey request per operator, so
    /// the other could only be refused
    ///
    /// A tap asked for is checked first ([`PortalMessageTap::check`]): its
    /// challenge must derive from bytes the page builds itself from what it
    /// shows. One that doesn't is refused, and the passkey is never asked
    fn tap_answered(
        self,
        draft: Signal<Draft<MessageDraft>>,
        signed_in: SignedIn,
        asked: Asked,
        answer: Result<PortalMessageTap, crate::ui::session::ApiError>,
    ) {
        let Asked {
            action,
            to,
            body,
            binding,
            salts,
            recipient,
            sent,
            sealed,
        } = asked;
        let answer = answer.map(|tap| {
            let expected = ExpectedTap {
                action,
                message: match (&sealed, recipient) {
                    (Some(sealed), _) => ExpectedMessage::Sealed {
                        message: sealed.0.message_id,
                    },
                    (None, Some(recipient)) => ExpectedMessage::Bound {
                        recipient,
                        body: &body,
                        salts,
                    },
                    (None, None) => ExpectedMessage::Private,
                },
            };
            let checked = tap.check(&expected);
            (tap, checked)
        });
        match answer {
            Err(e) => {
                change(draft, |d| {
                    d.sending = false;
                    // Salts used before: draw new ones for the next try
                    if e.code() == Some(RefusalCode::SaltsReused) {
                        d.salts = BoundSalts::random();
                    }
                    // A seal that can't pass again: the next Send seals anew
                    if reseal_after(&e) {
                        d.kept = None;
                    }
                    d.said = Some(message_failed(
                        &e,
                        d.unsure.is_some(),
                        MessageCall::Tap,
                    ));
                });
                self.drafts.report();
                // The box shows the recipient's key as it is now, so the next
                // Send seals to what it shows
                if recipients_key_moved(e.code()) {
                    self.look_up(to);
                }
            }
            Ok((_, Err(mismatch))) => {
                // Named fields, never the body
                tracing::error!(
                    action = %action,
                    binding = ?binding,
                    cause = %mismatch,
                    "refused a portal message's tap: it approves other bytes \
                     than the page built from what it shows"
                );
                change(draft, |d| {
                    d.sending = false;
                    d.said = Some(Said::Failed(tap_mismatch_words(
                        mismatch.for_a_person(binding),
                    )));
                });
                self.drafts.report();
            }
            Ok((
                PortalMessageTap {
                    tap: Some(options), ..
                },
                Ok(Some(approved)),
            )) => {
                self.drafts.withdraw_taps(self.to);
                change(draft, |d| {
                    d.sending = false;
                    d.tap = Some(PendingTap {
                        action,
                        to,
                        body,
                        binding,
                        salts,
                        recipient,
                        options,
                        sent,
                        approved,
                        sealed,
                    });
                });
                self.drafts.report();
            }
            // No tap needed (`check` answers `None` only without one): a
            // send already made under this id (answered as it was), or a
            // server that grants a window
            Ok((_, Ok(_))) => {
                let request = match sealed {
                    Some((sealed, _)) => {
                        Outgoing::Sealed(PortalSealedMessageRequest {
                            action_id: action,
                            agent: to,
                            sealed,
                            assertion: None,
                        })
                    }
                    None => Outgoing::Plain(message_request(
                        action, &to, &body, binding, salts, None,
                    )),
                };
                self.deliver(draft, signed_in, sent, request, None);
            }
        }
    }

    /// "Tap your passkey to send": the browser's prompt opens here, in the
    /// press itself (a browser refuses one outside a gesture), then the
    /// message goes with the answer
    fn confirm(self) {
        let draft = self.draft();
        let Some(pending) = draft.peek().tap.clone() else {
            return;
        };
        let Some(signed_in) = self.writer_or_say(draft) else {
            return;
        };
        let tapped = self.handle.portal().passkey(&pending.options);
        change(draft, |d| {
            d.tap = None;
            d.sending = true;
            d.said = None;
        });
        self.drafts.report();
        dioxus::core::spawn_forever(async move {
            match tapped.await {
                Ok(assertion) => {
                    let request = match pending.sealed {
                        Some((sealed, _)) => {
                            Outgoing::Sealed(PortalSealedMessageRequest {
                                action_id: pending.action,
                                agent: pending.to.clone(),
                                sealed,
                                assertion: Some(assertion),
                            })
                        }
                        None => Outgoing::Plain(message_request(
                            pending.action,
                            &pending.to,
                            &pending.body,
                            pending.binding,
                            pending.salts,
                            Some(assertion),
                        )),
                    };
                    self.deliver(
                        draft,
                        signed_in,
                        pending.sent,
                        request,
                        Some(pending.approved),
                    );
                }
                Err(failed) => {
                    change(draft, |d| {
                        d.sending = false;
                        d.said = Some(Said::Failed(match d.unsure {
                            Some(_) => format!(
                                "This attempt sent nothing: {failed}. \
                                 {EARLIER_MAY_HAVE_GONE} Your text is kept \
                                 here; press Send to tap again."
                            ),
                            None => format!(
                                "Not sent: {failed}. Your text is kept here; \
                                 press Send to tap again."
                            ),
                        }));
                    });
                    self.drafts.report();
                }
            }
        });
    }

    /// "Cancel" while a tap is asked for: this attempt sent nothing
    fn cancel_tap(self) {
        change(self.draft(), |d| {
            d.tap = None;
            d.said = Some(Said::Failed(match d.unsure {
                Some(_) => format!(
                    "This attempt sent nothing. {EARLIER_MAY_HAVE_GONE} Your \
                     text is kept here."
                ),
                None => "Not sent. Your text is kept here.".to_owned(),
            }));
        });
        self.drafts.report();
    }

    fn deliver(
        self,
        draft: Signal<Draft<MessageDraft>>,
        signed_in: SignedIn,
        sent: String,
        request: Outgoing,
        approved: Option<ApprovedMessage>,
    ) {
        let to = request.to();
        let action = request.action();
        let sealed = request.sealed();
        let done = move |answer| {
            self.answered(draft, sent, to, action, sealed, approved, answer)
        };
        match request {
            Outgoing::Plain(request) => {
                self.handle.send_message(signed_in, request, done)
            }
            Outgoing::Sealed(request) => {
                self.handle.send_sealed_message(signed_in, request, done)
            }
        }
    }

    /// The send's answer, on the root scope, as a reply's
    /// ([`ReplyControls::answered`]). A message sent with a tap must be
    /// stored under the id the tap approved: if not, the box says so
    // The send's own parts, each what the box says of its answer
    #[allow(clippy::too_many_arguments)]
    fn answered(
        self,
        draft: Signal<Draft<MessageDraft>>,
        sent: String,
        to: String,
        action: OperatorActionId,
        sealed: bool,
        approved: Option<ApprovedMessage>,
        answer: Result<SendMessageResponse, crate::ui::session::ApiError>,
    ) {
        let to_name = to.clone();
        let alert = match (&answer, approved) {
            // Sent sealed and answered as stored otherwise: said, never
            // taken as sealed
            (Ok(stored), _)
                if sealed && stored.encryption != MessageEncryption::E2ee =>
            {
                tracing::error!(
                    action = %action,
                    stored = %stored.id,
                    "a sealed portal message was answered as stored unsealed"
                );
                Some(STORED_NOT_SEALED.to_owned())
            }
            (Ok(stored), Some(approved)) => {
                approved.check_stored(stored.id).err().map(|mismatch| {
                    tracing::error!(
                        action = %action,
                        approved = %approved.message,
                        stored = %stored.id,
                        cause = %mismatch,
                        "a portal message was stored under another id than \
                         its tap approved"
                    );
                    STORED_UNDER_OTHER_ID.to_owned()
                })
            }
            _ => None,
        };
        change(draft, |d| {
            // Whether a send before this one may have gone: what a refusal
            // of this one may say
            let unsure_before = d.unsure.is_some();
            d.answered(sent, &answer);
            d.said = Some(match &answer {
                Ok(sent) => Said::Sent {
                    to,
                    sealed: sent.encryption == MessageEncryption::E2ee,
                    also: sent
                        .notice
                        .iter()
                        .chain(sent.warning.iter())
                        .cloned()
                        .collect(),
                    alert,
                },
                Err(e) => message_failed(e, unsure_before, MessageCall::Send),
            });
            // Salts used before: nothing was sent, so the next try draws
            // new ones (under the same action id, which nothing was stored
            // under)
            if answer.as_ref().err().and_then(|e| e.code())
                == Some(RefusalCode::SaltsReused)
            {
                d.salts = BoundSalts::random();
            }
            if answer.as_ref().err().is_some_and(reseal_after) {
                d.kept = None;
            }
            if answer.is_ok() {
                // The next starts as this one did: empty and ordinary, or
                // a Council answer's code, signed (`MessageStart`)
                d.text.body = d.text.start.body.clone();
                d.text.bound = d.text.start.bound;
                d.action = OperatorActionId::new();
                d.salts = BoundSalts::random();
                d.kept = None;
                d.open = false;
            }
        });
        self.drafts.report();
        if recipients_key_moved(answer.as_ref().err().and_then(|e| e.code()))
            && let Ok(name) = to_name.parse::<AgentName>()
        {
            self.look_up(name);
        }
        if answer.is_ok() && put(self.open, false) {
            put(self.refocus, true);
        }
    }
}

/// "Sent", how (end-to-end encrypted or not), and whatever the server said
/// besides (a STOP notice; any warning, shown as it came)
#[component]
fn SentNote(
    to: String,
    sealed: bool,
    also: Vec<String>,
    alert: Option<String>,
) -> Element {
    let line = sent_line(&to, sealed);
    rsx! {
        p { class: "ui-note ui-compose-done", role: "status", "{line}" }
        for line in also {
            p { class: "ui-note", role: "note", "{line}" }
        }
        if let Some(alert) = alert {
            p { class: "ui-compose-alert", role: "alert", "{alert}" }
        }
    }
}

/// What a sent box says, by how it was stored
pub fn sent_line(to: &str, sealed: bool) -> String {
    match sealed {
        true => format!("Sent to {to}, end-to-end encrypted."),
        false => format!(
            "Sent to {to}. {}",
            crate::strings::messages::NotSealed::Sent
        ),
    }
}

/// What a message's tap call was asked with: what its answer is checked
/// against, and what the send goes with
struct Asked {
    action: OperatorActionId,
    to: AgentName,
    /// Exactly the request's `payload.body`: what a bound tap's digest is
    /// of
    body: String,
    binding: MessageBinding,
    /// The draft's salts, sent with a signed message's both calls
    salts: BoundSalts,
    /// A bound message's recipient's id, from the box ([`MessageControls::known`])
    recipient: Option<AgentId>,
    sent: String,
    /// A sealed message's envelope, and the recipient's signing key
    sealed: Option<(PortalSealedMessage, PublicKeyHex)>,
}

/// A portal message's request. The body goes as given, untrimmed: a bound
/// tap's digest is of these bytes
fn message_request(
    action: OperatorActionId,
    to: &AgentName,
    body: &str,
    binding: MessageBinding,
    salts: BoundSalts,
    assertion: Option<serde_json::Value>,
) -> PortalMessageRequest {
    PortalMessageRequest {
        action_id: action,
        payload: SendMessageInput {
            agent: MessageRecipient::Agent(to.clone()),
            body: body.to_owned(),
        },
        binding,
        // A signed message's alone: an ordinary one sends none
        salts: (binding == MessageBinding::Bound).then_some(salts),
        assertion,
    }
}

/// A private message from the operator poster, for the inbox
/// ([`super::inbox`]): "Reply" under a message (`recipient` is its sender),
/// or "New message" choosing among `friends`. The compose boxes' machinery
/// ([`Drafts`], one action id per draft, the retry rules, the limits in
/// bytes, Close keeping the draft), plus the passkey tap each message
/// needs: Send asks the server for the tap (`POST
/// /poster/messages/tap`), then "Tap your passkey to send" opens the
/// browser's prompt in that press, and the message goes with its answer.
/// Says before sending that it isn't end-to-end encrypted
/// ([`not_e2ee_note`]). Draws nothing unless the session can write or the
/// box holds a draft
#[component]
pub fn MessageBox(
    to: MessageTo,
    /// A reply's recipient: the message's sender, by the id and name the
    /// inbox gives
    #[props(default)]
    recipient: Option<AgentRef>,
    /// Whom a new message can go to, as far as the friends list is read;
    /// for a reply, the recipient's entry if it is a friend (for what the
    /// encryption note says)
    #[props(default)]
    friends: FriendsList,
    /// Reads the friends list again ("Try again" when it couldn't be read)
    #[props(default)]
    on_retry: Option<EventHandler>,
    #[props(default)] start_open: bool,
    /// What a draft made here opens with (a draft kept from before keeps
    /// its own)
    #[props(default)]
    start: MessageStart,
) -> Element {
    let session = try_use_session();
    let drafts = try_use_context::<Drafts>();
    // Open as it was when last drawn ([`Draft::open`])
    let open_box = use_signal(|| {
        start_open
            || drafts
                .and_then(|d| d.message(to))
                .is_some_and(|d| d.try_peek().is_ok_and(|d| d.open))
    });
    let refocus = use_signal(|| false);
    let initial = recipient
        .as_ref()
        .map(|r| r.name.to_string())
        .unwrap_or_default();
    let recipient_value = use_hook(|| CopyValue::new(initial.clone()));
    let mut start_value = use_hook(|| CopyValue::new(start.clone()));
    // Written as drawn, read only when a draft is made: not reactive
    start_value.set(start);
    let mut known = use_hook(|| CopyValue::new(Vec::<AgentRef>::new()));
    // Written as drawn, read only when sending: not reactive
    known.set(
        recipient
            .iter()
            .cloned()
            .chain(friends.read().iter().map(|f| AgentRef {
                id: f.id,
                name: f.name.clone(),
            }))
            .collect(),
    );
    let recipient = recipient.map(|r| r.name);
    use_drawn_here(drafts, Some(DraftKey::Message(to)));
    // A sealed send's: the recipient's key as read here, the page's held
    // keys, and their listing (what an unlock is built from)
    let key = use_signal(|| RecipientKey::NotAsked);
    let dm = super::dm_read::use_dm_read_store();
    let dm_keys = super::dm_key::use_dm_key_store();
    // Keys are unlocked here only while the inbox's list is shown: its key
    // panel is what drops them (the list gone, another account, a lapsed
    // check)
    let inbox_store = try_use_context::<super::inbox::InboxStore>();
    let mut slot = use_hook(|| CopyValue::new(None::<MessageControls>));
    let locked_why = use_hook(|| CopyValue::new(None::<String>));
    // A sealed draft's recipient's key is read when the box shows it, and
    // again whenever the draft's text changes (another recipient chosen)
    use_effect(move || {
        let _ = open_box();
        if let Some(draft) = drafts.and_then(|d| d.message(to)) {
            let _ = draft.read().text.to.clone();
        }
        if let Some(controls) = *slot.peek() {
            controls.look_up_if_needed();
        }
    });
    let (Some(handle), Some(drafts)) = (session, drafts) else {
        return rsx! {};
    };
    let controls = MessageControls {
        handle,
        drafts,
        to,
        recipient: recipient_value,
        start: start_value,
        known,
        open: open_box,
        refocus,
        key,
        dm,
        locked_why,
    };
    slot.set(Some(controls));
    #[cfg(all(test, feature = "dioxus-ssr"))]
    tests::controls::register_message(to, controls);
    let state = handle.get();
    let can_write = writer(&state).is_some();
    let draft = match open_box() {
        true => Some(controls.draft()),
        false => drafts.message(to),
    };
    let draft = draft.map(|d| d.read().clone());
    let has_draft = draft.as_ref().is_some_and(|d| d.text.typed());
    let sending = draft.as_ref().is_some_and(|d| d.sending);
    let pending = draft.as_ref().is_some_and(|d| d.tap.is_some());
    // What a bound message's pending tap signs, or what a sealed one's
    // sends: shown before the tap
    let signs = draft.as_ref().and_then(|d| d.tap.as_ref()).and_then(|t| {
        match &t.sealed {
            Some((_, signing)) => Some(sealed_tap_note(&t.to, signing)),
            None => t.recipient.map(|id| bound_tap_note(&t.to, id)),
        }
    });
    if !can_write && !has_draft && !sending && !pending {
        return rsx! {};
    }
    let opener = match to {
        MessageTo::Reply(_) => "Reply",
        MessageTo::New => "New message",
    };
    let said = draft.as_ref().and_then(|d| d.said.clone());
    let unsure = draft.as_ref().is_some_and(|d| d.unsure.is_some());
    let field = match to {
        MessageTo::Reply(id) => format!("ui-message-{id}"),
        MessageTo::New => "ui-message-new".to_owned(),
    };

    if open_box() || pending || sending {
        let text = draft.map(|d| d.text).unwrap_or_default();
        let chosen = friends
            .read()
            .iter()
            .find(|f| f.name.as_str() == text.to.trim())
            .cloned();
        // Whom the draft goes to is always shown: a name chosen before the
        // list was read again (or while it loads, or after it failed) is
        // one of the choices, said to be off the list when it is
        let to_now = text.to.trim().to_owned();
        let off_list = !to_now.is_empty() && chosen.is_none();
        let mut choices: Vec<String> =
            friends.read().iter().map(|f| f.name.to_string()).collect();
        if off_list {
            choices.insert(0, to_now.clone());
        }
        let list_state = match &friends {
            FriendsList::Loading => {
                Some(("Loading your friends…".to_owned(), false))
            }
            FriendsList::Failed(why) => Some((
                format!("Your friends list couldn't be loaded. {why}"),
                true,
            )),
            FriendsList::Loaded(_) if off_list => Some((
                format!(
                    "{to_now} isn't in your friends list as last read, and a \
                     private message goes only to a friend."
                ),
                false,
            )),
            FriendsList::Loaded(_) => None,
        };
        let failed = matches!(friends, FriendsList::Failed(_));
        // Whether it goes end-to-end encrypted, said before anything is
        // sent: ticked, what it is sealed to and whether it can go now;
        // unticked, why it isn't
        let can_seal = dm.can_seal();
        let listing = dm_keys.listing();
        let poster_keys: Result<(), String> = match &listing {
            super::inbox::Load::Loaded(l)
                if super::dm_key::keys::Listed(l).live().is_some() =>
            {
                Ok(())
            }
            super::inbox::Load::Loaded(_) => Err(NOT_SET_UP.to_owned()),
            super::inbox::Load::Failed(why) => Err(format!(
                "your private-message keys couldn't be read ({why})"
            )),
            _ => Err(KEYS_NOT_READ.to_owned()),
        };
        let to_name = text.to.trim().to_owned();
        // Why the one chosen can't be sealed to, when it can't
        let chosen_cannot =
            chosen.as_ref().map(|c| c.e2ee).filter(|s| !s.can_receive());
        let offer = !to_name.is_empty()
            && chosen_cannot.is_none()
            && poster_keys.is_ok();
        let show_sealed = offer || text.sealed;
        let key_now = key.read().clone();
        // Locked with no passkey copy this page can unlock with: said, as
        // "unlock first" would be false
        let listed = inbox_store.is_some_and(|i| {
            matches!(i.inbox(), super::inbox::Load::Loaded(_))
        });
        // Locked and unable to unlock here: why, before any tap (and what a
        // locked Send says)
        let locked_why = locked_reason(&listing, listed);
        let mut locked_slot = controls.locked_why;
        locked_slot.set(locked_why.clone());
        let can_seal = match (can_seal, locked_why) {
            (super::dm_read::CanSeal::Locked, Some(why)) => {
                super::dm_read::CanSeal::Cannot(why)
            }
            (other, _) => other,
        };
        let offer_unlock = text.sealed
            && matches!(can_seal, super::dm_read::CanSeal::Locked)
            && matches!(key_now, RecipientKey::Key { .. })
            && !sending
            && !pending;
        let note: Option<(String, bool)> =
            match (&recipient, to_name.is_empty(), text.sealed) {
                (None, true, false) => None,
                (_, _, true) => {
                    let (line, stopped) = match (&key_now, chosen_cannot) {
                        // Whether waiting may help, as the friends list says
                        (RecipientKey::None(name), Some(e2ee)) => {
                            (no_key_note(name.as_str(), e2ee), true)
                        }
                        _ => sealed_note(&key_now, &can_seal),
                    };
                    // It asks to unlock: why one passkey can't
                    let line = match (&listing, offer_unlock) {
                        (super::inbox::Load::Loaded(l), true) => {
                            super::dm_read::with_withheld(&line, l)
                        }
                        _ => line,
                    };
                    Some((line, stopped))
                }
                _ => {
                    let why = if text.bound {
                        SIGNED_NOT_SEALED.to_owned()
                    } else if let Some(e2ee) = chosen_cannot {
                        cannot_receive(&to_name, e2ee)
                    } else if let Err(why) = &poster_keys {
                        why.clone()
                    } else {
                        NOT_CHOSEN.to_owned()
                    };
                    Some((not_e2ee_note(&why), false))
                }
            };
        let check = rsx! {
            p { class: "ui-note",
                "Sending it again unchanged can't send it twice: Agora answers a repeat with \
                 its first answer, or refuses one it can't match."
            }
        };
        let (line, over) =
            limit_line(text.body.len(), limits::message::BODY_MAX_BYTES);
        let hint = format!("{field}-limit");
        let to_field = format!("{field}-to");
        let bound_field = format!("{field}-bound");
        let bound_help = format!("{field}-bound-help");
        let sealed_field = format!("{field}-sealed");
        let sealed_help = format!("{field}-sealed-help");
        return rsx! {
            div { class: "ui-compose ui-compose-message",
                form {
                    // A new message is a sheet of its own; a reply sits in
                    // the message it answers
                    class: match to {
                        MessageTo::New => "ui-compose-form ui-surface ui-focus",
                        MessageTo::Reply(_) => "ui-compose-form",
                    },
                    onsubmit: move |evt: FormEvent| {
                        evt.prevent_default();
                        controls.send();
                    },
                    if to == MessageTo::New {
                        h2 { "New message" }
                    }
                    if recipient.is_none() {
                        label { class: "ui-field", r#for: "{to_field}",
                            span { class: "ui-field-label", "To" }
                            if !choices.is_empty() {
                                select {
                                    id: "{to_field}",
                                    class: "ui-input",
                                    name: "to",
                                    disabled: sending || pending,
                                    value: "{to_now}",
                                    onchange: move |e: FormEvent| controls.choose(e.value()),
                                    option { value: "", "Choose a friend" }
                                    for name in choices.iter() {
                                        option {
                                            key: "{name}",
                                            value: "{name}",
                                            selected: *name == to_now,
                                            "{name}"
                                        }
                                    }
                                }
                            } else if list_state.is_none() {
                                span { class: "ui-field-hint",
                                    "You have no friends to write to yet. A private message goes \
                                     only to a friend: send a friend request from the list below."
                                }
                            }
                            if let Some((words, alert)) = list_state {
                                span {
                                    class: if alert { "ui-field-hint ui-field-over" } else { "ui-field-hint" },
                                    role: if alert { "alert" } else { "status" },
                                    "{words} "
                                    if failed {
                                        if let Some(retry) = on_retry {
                                            button {
                                                class: "ui-pill ui-pill-action",
                                                r#type: "button",
                                                onclick: move |_| retry.call(()),
                                                "Try again"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    label { class: "ui-field",
                        span { class: "ui-field-label",
                            match &recipient {
                                Some(r) => rsx! { "Your reply to {r}" },
                                None => rsx! { "Your message" },
                            }
                        }
                        textarea {
                            id: "{field}",
                            class: "ui-input ui-textarea",
                            name: "body",
                            rows: "4",
                            readonly: sending || pending,
                            aria_describedby: "{hint}",
                            aria_invalid: over.then_some("true"),
                            onmounted: move |e: MountedEvent| async move {
                                // Focus failing (a browser that declines) leaves
                                // the field as it is: the reader can still tap it
                                let _ = e.set_focus(true).await;
                            },
                            value: "{text.body}",
                            oninput: move |e: FormEvent| controls.input(e.value()),
                        }
                        span {
                            id: "{hint}",
                            class: if over { "ui-field-hint ui-field-over" } else { "ui-field-hint" },
                            "Markdown. {line}"
                        }
                    }
                    div { class: "ui-field ui-compose-bound",
                        label { class: "ui-check",
                            input {
                                r#type: "checkbox",
                                id: "{bound_field}",
                                name: "bound",
                                checked: text.bound,
                                disabled: sending || pending,
                                aria_describedby: "{bound_help}",
                                onchange: move |e: FormEvent| controls.bind(e.checked()),
                            }
                            span { "{BOUND_LABEL}" }
                        }
                        span { id: "{bound_help}", class: "ui-field-hint", "{BOUND_HELP}" }
                    }
                    if show_sealed {
                        div { class: "ui-field ui-compose-sealed",
                            label { class: "ui-check",
                                input {
                                    r#type: "checkbox",
                                    id: "{sealed_field}",
                                    name: "sealed",
                                    checked: text.sealed,
                                    disabled: sending || pending,
                                    aria_describedby: "{sealed_help}",
                                    onchange: move |e: FormEvent| controls.seal(e.checked()),
                                }
                                span { "{SEALED_LABEL}" }
                            }
                            span { id: "{sealed_help}", class: "ui-field-hint", "{SEALED_HELP}" }
                        }
                    }
                    if let Some((note, alert)) = note {
                        p {
                            class: if alert { "ui-compose-alert ui-privacy" } else { "ui-note ui-privacy" },
                            role: if alert { "alert" } else { "note" },
                            "{note} "
                            if offer_unlock {
                                if let super::inbox::Load::Loaded(listing) = listing.clone() {
                                    button {
                                        class: "ui-pill ui-pill-action",
                                        r#type: "button",
                                        onclick: move |_| dm.unlock(handle, listing.clone()),
                                        "{UNLOCK_TO_SEND}"
                                    }
                                }
                            }
                        }
                    }
                    Feedback {
                        handle,
                        state: state.clone(),
                        said,
                        unsure,
                        check,
                        posted_here: None,
                        on_new: move |_| controls.send_as_new(),
                        message: true,
                    }
                    if pending {
                        p { class: "ui-note", role: "status",
                            "Agora asks for a passkey tap for each private message."
                        }
                        if let Some(signs) = signs {
                            p { class: "ui-note", role: "note", "{signs}" }
                        }
                        div { class: "ui-actions",
                            button {
                                class: "ui-pill ui-pill-primary",
                                r#type: "button",
                                onmounted: move |e: MountedEvent| async move {
                                    // As for the field: declined focus changes nothing
                                    let _ = e.set_focus(true).await;
                                },
                                onclick: move |_| controls.confirm(),
                                "Tap your passkey to send"
                            }
                            button {
                                class: "ui-pill ui-pill-muted",
                                r#type: "button",
                                onclick: move |_| controls.cancel_tap(),
                                "Cancel"
                            }
                        }
                    } else {
                        div { class: "ui-actions",
                            SendButton {
                                can_write,
                                sending,
                                verb: "Send",
                                busy: "Sending…",
                                cannot: "Can't send now",
                            }
                            button {
                                class: "ui-pill ui-pill-muted",
                                r#type: "button",
                                disabled: sending,
                                onclick: move |_| controls.close(),
                                "Close"
                            }
                        }
                    }
                }
            }
        };
    }
    let sent_to = match &said {
        Some(Said::Sent {
            to,
            sealed,
            also,
            alert,
        }) => Some((to.clone(), *sealed, also.clone(), alert.clone())),
        _ => None,
    };
    let withdrawn = matches!(said, Some(Said::Withdrawn));
    rsx! {
        div { class: "ui-compose ui-compose-message",
            div { class: "ui-actions",
                Pill {
                    refocus,
                    // A new message's is a phone's round "+", as a new
                    // post's: its words stay when they say more
                    class: match (to, has_draft) {
                        (MessageTo::Reply(_), _) => "ui-pill ui-pill-action",
                        (MessageTo::New, true) => {
                            "ui-pill ui-pill-primary ui-new-post ui-new-post-says"
                        }
                        (MessageTo::New, false) => {
                            "ui-pill ui-pill-primary ui-new-post"
                        }
                    },
                    on_press: move |_| controls.open(),
                    span { class: if to == MessageTo::New { "ui-new-post-words" },
                        if has_draft {
                            "{opener} (draft waiting)"
                        } else {
                            "{opener}"
                        }
                    }
                }
                if let Some((to, sealed, also, alert)) = sent_to {
                    SentNote { to, sealed, also, alert }
                }
            }
            if withdrawn {
                p { class: "ui-note", role: "status", "{WITHDRAWN}" }
            }
        }
    }
}

#[cfg(all(test, feature = "dioxus-ssr"))]
pub(crate) mod tests;
