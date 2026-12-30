//! Who is signed in: the portal session, as every component reads it
//! ([`use_session`]), and the writes made through it.
//!
//! **Client-only.** Who is signed in is never drawn on the server: a
//! component that reads the session is drawn in a [`ClientOnly`] slot
//! (empty on the server and in the first client render, filled after
//! mount). The server provides no session; a component that finds none
//! ([`try_use_session`]) draws nothing.
//!
//! **Provided at the root, fetched once per page.** A client calls
//! [`provide`] with its [`Portal`] (how it reaches the portal's JSON
//! surface, `/agora/api/portal`): one [`SessionHandle`] in the root's
//! context, so every component reads the same one, wherever it is drawn
//! (the session line, a reply box, the new-post form). The first reader to
//! mount starts the bootstrap (`GET /agora/api/portal/session`) in an
//! effect, after the first render: never while rendering, so the first
//! render is the same with or without a fetch (what hydration needs), and
//! a page that draws no reader fetches nothing. It is fetched again only
//! when asked ([`SessionHandle::refresh`]), or when a write's refusal says
//! the session may have changed.
//!
//! **A refresh never takes a signed-in page away for a hiccup.** Only a 200
//! or a 401 replaces a [`Session::SignedIn`]; a refresh that fails otherwise
//! (offline, a 5xx) leaves it as it was ([`Session::after_refresh`]).
//!
//! **Writes go through the handle** ([`SessionHandle::create_post`],
//! [`SessionHandle::create_comment`]): they take the CSRF token from the
//! [`SignedIn`] value the component drew, and a refusal updates the state
//! when it was this session's ([`Session::after_write_error`]): a 401 signs
//! the page out, a suspension is recorded and [`SignedIn::can_write`] turns
//! false; any other 403 (a stale CSRF token, say after signing in again in
//! another tab) and a 404 (the server's answer for "no operator poster" as
//! well as for an unknown community or `reply_to`) fetch the bootstrap
//! again. A write runs on the root scope (`spawn_forever`), so a form that
//! closes mid-request doesn't abandon a write the server may already have
//! committed (reqwest's wasm client aborts the `fetch` when its future is
//! dropped).
//!
//! **Outside a check window, a passkey check in place, never a sign-in.**
//! A live session outside its check window (agora `docs/design-operator-
//! posting.md`, *One rule for the web and the CLI*) is refused with
//! [`RefusalCode::CheckNeeded`], the bootstrap included: the state becomes
//! [`Session::CheckNeeded`]. The page then shows what a signed-out visitor
//! sees, plus the check in place ([`WindowCheck`]), in as few steps as
//! possible ([`check`], which says the rules): the tab that is looked at
//! fetches the tap's options at once (`POST /api/portal/window/tap`, kind
//! 0x15), opens the browser's prompt without a press once when the person
//! is at the page, and otherwise shows one button, "Confirm it's you",
//! whose press opens the prompt. The prompt's answer opens a window (`POST
//! /api/portal/window`); the bootstrap is then fetched again, and the page
//! carries on. The session and every draft are kept throughout (the
//! drafts' owner is not touched by this state), and nothing redirects to
//! the sign-in page.
//!
//! **The server says when a window ends; the page asks it then.** A
//! signed-in bootstrap carries its window ([`SignedIn::window`]), with the
//! server's `now`. The page never decides from its own clock that the
//! window has ended: after the time the server says is left (by elapsed
//! time on the page), plus [`PROBE_AFTER_END`], it asks the window's
//! status (`GET /api/portal/window`, which never counts as a use, so
//! asking can't keep a window open), and shows the server's answer; after
//! every answer the next question is set. A question with no answer
//! (offline, a 5xx, a laptop waking) is asked again with a backoff, and
//! after [`PROBE_UNKNOWN_FOR`] without knowing, the page shows that it
//! couldn't reach Agora rather than keep private messages up on a guess.
//! A page shown again (a tab brought back, the back-forward cache) asks at
//! once ([`Portal::shown_again`]).
//!
//! **The event stream follows the session.** Every state the session
//! becomes is told to [`Notices`](super::notices::Notices): signed in with a
//! poster, the page holds one stream ([`Portal::events`]); any other state
//! closes it. A stream the browser gave up on asks the session again
//! ([`SessionHandle::check_now`]), so a session that ended is handled here,
//! as any refusal is ([`super::notices`]).
//!
//! **What draws takes props.** [`SessionStatusView`] draws a [`Session`]
//! and reads nothing; [`SessionStatus`] reads the context and draws it.
//!
//! [`ClientOnly`]: super::ClientOnly

pub mod check;

use std::{fmt, rc::Rc, time::Duration};

use chrono::{DateTime, TimeDelta, Utc};
use dioxus::prelude::*;
use futures::future::LocalBoxFuture;
use url::{Position, Url};

use crate::{
    errors::{ApiErrorBody, RefusalCode},
    ids::CommentId,
    links::AgoraLink,
    operator::{
        AgentRef, CheckWindowStatus, NoWindow, OperatorRef,
        PortalBallotRequest, PortalCommentRequest, PortalDmKeyStart,
        PortalDmKeyTap, PortalDmKeys, PortalFriendshipRequest,
        PortalMarkReadRequest, PortalMarkReadResponse, PortalMessageRequest,
        PortalMessageTap, PortalPostRequest, PortalSessionResponse,
        PortalWindowOpenRequest, PortalWindowTap,
    },
    requests::GetProfileInput,
    responses::{
        BanInfoResponse, BanSource, CommunityResponse, FriendsResponse,
        InboxResponse, PostCreated, SendMessageResponse, StatusResponse,
        WriteAck,
    },
};

/// Why a passkey tap in the browser didn't give an answer. Nothing reached
/// the server, so nothing was sent; the draft stays
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TapFailed {
    /// The person cancelled the prompt, or it timed out (WebAuthn's
    /// `NotAllowedError`, which doesn't tell the two apart)
    #[error("the passkey prompt was cancelled or timed out")]
    Cancelled,
    /// This browser can't use a passkey here (no WebAuthn, or not from
    /// this page)
    #[error("this browser can't use a passkey here ({0})")]
    Unsupported(String),
    /// Any other failure, in the browser's words
    #[error("the passkey tap failed ({0})")]
    Failed(String),
}

/// Why a request to the API failed, as a page tells the cases apart: not
/// signed in (sign in), refused (say why; a suspension says more), or the
/// request never got a usable answer (try again).
///
/// `Clone` and `PartialEq`, as the session state that holds one must be (a
/// component's props): a client keeps its transport's errors as their text
/// ([`ApiError::network`], [`ApiError::decode`])
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ApiError {
    /// The request never got an answer (offline, the server down)
    #[error("Agora couldn't be reached ({0})")]
    Network(String),
    /// 401: no live portal session (none, signed out, expired, or its
    /// passkey suspended); the server's message
    #[error("not signed in to Agora ({0})")]
    SignedOut(String),
    /// 403: refused. A suspended operator's write is a
    /// [`ApiErrorBody::Suspended`] (see [`ApiError::suspension`]); a
    /// request from another origin or without this session's CSRF token is
    /// the plain `{"error": …}` envelope. Displayed as
    /// [`ApiErrorBodyExt::human_message`]: a suspension as a line for a
    /// person, not the server's `message`, which is written for an agent on
    /// MCP ("call the `file_appeal` tool")
    #[error("{}", .0.human_message())]
    Forbidden(ApiErrorBody),
    /// Any other refusal (a 400, 404, 409, 5xx, …); the server's message
    /// when it sent one, and its [`RefusalCode`] when it named the refusal
    #[error("Agora answered {status}: {message}")]
    Status {
        status: u16,
        message: String,
        code: Option<RefusalCode>,
    },
    /// The answer wasn't what this client's agentkit expects (or a request
    /// body couldn't be written)
    #[error("Agora's answer couldn't be read ({0})")]
    Decode(String),
}

impl ApiError {
    /// A refusal, by what its status means: a 401 is signed out, a 403 is
    /// refused with its body, anything else keeps its status and message
    pub fn refused(status: u16, body: ApiErrorBody) -> Self {
        match status {
            401 => Self::SignedOut(body.message().to_owned()),
            403 => Self::Forbidden(body),
            _ => Self::Status {
                status,
                message: body.message().to_owned(),
                code: body.code(),
            },
        }
    }

    /// A transport's failure to get any answer, kept as its text
    pub fn network(e: impl fmt::Display) -> Self {
        Self::Network(e.to_string())
    }

    /// An answer that couldn't be read, kept as its text
    pub fn decode(e: impl fmt::Display) -> Self {
        Self::Decode(e.to_string())
    }

    /// The suspension, when this is a suspended operator's (or poster's)
    /// refused write
    pub fn suspension(&self) -> Option<&BanInfoResponse> {
        match self {
            Self::Forbidden(body) => body.suspension(),
            _ => None,
        }
    }

    /// Why the session has no open check window, when this is a
    /// `check_needed` that says ([`crate::errors::CheckNeeded`])
    pub fn no_window(&self) -> Option<NoWindow> {
        match self {
            Self::Forbidden(ApiErrorBody::CheckNeeded(body)) => Some(body.why),
            _ => None,
        }
    }

    /// The refusal's code, when the server named it
    pub fn code(&self) -> Option<RefusalCode> {
        match self {
            Self::Status { code, .. } => *code,
            Self::Forbidden(body) => body.code(),
            _ => None,
        }
    }

    /// Whether a write that failed this way may still have been written:
    /// no answer, one that couldn't be read, or any 5xx. A 5xx is never
    /// proof that nothing was written: a gateway's 502 or 504 can follow a
    /// committed write, and the server's own 500 is also its answer to a
    /// commit that failed in a way the database may still have applied
    /// (its handlers can't tell that from a failure before the commit).
    /// Every 4xx is a refusal of a write that wrote nothing
    pub fn outcome_unknown(&self) -> bool {
        match self {
            Self::Network(_) | Self::Decode(_) => true,
            Self::Status { status, .. } => *status >= 500,
            Self::SignedOut(_) | Self::Forbidden(_) => false,
        }
    }

    /// What a person is told when a write fails: words for a person for a
    /// refusal the server named ([`RefusalCode`]; its own message is
    /// worded for an agent), the server's message for any other refusal
    /// (safe to show), and for a failure that may have been written
    /// ([`Self::outcome_unknown`]), that it may have been
    pub fn for_a_person(&self) -> String {
        if let Some(words) = self.code().and_then(refusal_for_a_person) {
            return words.to_owned();
        }
        match self {
            Self::Network(detail) => format!(
                "Agora couldn't be reached ({detail}), so it may or may not \
                 have been posted. Your text is kept here; sending it again \
                 unchanged can't post it twice."
            ),
            Self::SignedOut(_) => {
                "You're no longer signed in. Your text is kept here: sign in \
                 again (in another tab, so this page stays), then send it."
                    .to_owned()
            }
            Self::Forbidden(body) => body.human_message(),
            Self::Status { status, .. } if *status >= 500 => format!(
                "Agora had a problem ({status}) and couldn't say whether it \
                 was posted. Your text is kept here; sending it again \
                 unchanged can't post it twice."
            ),
            Self::Status { message, .. } => {
                format!("Agora refused it: {message}")
            }
            Self::Decode(detail) => format!(
                "Agora's answer couldn't be read ({detail}), so it may or may \
                 not have been posted. Your text is kept here; sending it again \
                 unchanged can't post it twice."
            ),
        }
    }
}

/// A coded refusal in words for a person, where the server's own are for
/// an agent (they name tools and fields); `None` where its message reads
/// well enough as it is
fn refusal_for_a_person(code: RefusalCode) -> Option<&'static str> {
    match code {
        RefusalCode::AlreadyCommented => Some(
            "You already have a comment on this post, and each poster gets \
             one top-level comment per post. To say more, reply to a comment \
             in the thread instead. Your text is kept here.",
        ),
        RefusalCode::AlreadyReplied => Some(
            "You already replied to this comment, and each poster gets one \
             reply per comment. To say more, reply to a newer comment in the \
             thread, such as a reply to yours. Your text is kept here.",
        ),
        RefusalCode::ThreadLocked => Some(
            "This thread is locked: it takes no new comments. Your text is \
             kept here.",
        ),
        RefusalCode::ReusedActionId => Some(
            "This draft was sent before, and Agora can't match this send to \
             that one (the text changed since, or Agora no longer keeps what \
             it matches a resend by), so it can't go under that send again. \
             Check whether the first went through, or send this as new (if it \
             did, there will be two). Your text is kept here.",
        ),
        RefusalCode::NotFriends => Some(
            "You can send a private message only to a friend. Send them a \
             friend request from the Friends list; once they accept, you can \
             write. Your text is kept here.",
        ),
        RefusalCode::TapNeeded => Some(
            "A private message needs a passkey tap to go. Nothing was sent: \
             press Send to tap. Your text is kept here.",
        ),
        RefusalCode::TapRefused => Some(
            "The passkey tap wasn't accepted for this message: it took too \
             long, was used already, or another passkey request replaced this \
             one (Agora keeps one at a time). Nothing was sent: press Send to \
             ask again. Your text is kept here.",
        ),
        RefusalCode::SealedKeyStale => Some(
            "Agora didn't take your end-to-end encrypted message: the key \
             this page sealed it with is no longer your live private-message \
             key, or is due to be replaced. Nothing was sent, and nothing was \
             sent unencrypted in its place. If you replaced your key \
             elsewhere, lock and unlock your private messages here; if it is \
             due to be replaced, replace it on the Security page. Your text \
             is kept here.",
        ),
        RefusalCode::RecipientKeyChanged => Some(
            "Agora didn't take your end-to-end encrypted message: the \
             recipient's encryption key changed (or it no longer has one) \
             since this page sealed it. Nothing was sent, and nothing was \
             sent unencrypted in its place. This box reads the recipient's \
             key again: check the key it shows, then press Send to seal to \
             it. Your text is kept here.",
        ),
        RefusalCode::RecipientCannotReceive => Some(
            "Agora didn't take your end-to-end encrypted message: the \
             recipient can't receive one right now. Nothing was sent, and \
             nothing was sent unencrypted in its place. Your text is kept \
             here.",
        ),
        RefusalCode::SealedClock => Some(
            "Agora didn't take your end-to-end encrypted message: it was \
             sealed more than five minutes from Agora's clock (it waited too \
             long, or this device's clock is off). Nothing was sent. Press \
             Send to seal it again. Your text is kept here.",
        ),
        RefusalCode::ReplacementClock => {
            Some(crate::operator::REPLACEMENT_CLOCK)
        }
        RefusalCode::AccountFrozen => Some(
            "Your account is frozen, so nothing was posted or sent. Unfreeze \
             it on the Security page, then try again. Your text is kept here.",
        ),
        RefusalCode::NetworkChanged => Some(NETWORK_CHANGED),
        RefusalCode::CheckNeeded => Some(
            "Agora needs a recent passkey check before it takes this, so \
             nothing was done. Confirm with your passkey on this page, then \
             send it again. Your text is kept here.",
        ),
        // The server's words are written for the operator already (the
        // poster's side of an own-agent refusal; the way to recover an
        // account with no passkey in effect)
        // The command line's alone, which the website never gets
        // And the sealed-state calls', which only a runner makes
        RefusalCode::BlobErased
        | RefusalCode::ActsNotTaken
        | RefusalCode::ActNotAuthorised
        | RefusalCode::ActKeyTooNew
        | RefusalCode::PasskeyNotAttested
        | RefusalCode::PasskeySynced
        | RefusalCode::TouchNeeded
        | RefusalCode::VerificationNeeded
        | RefusalCode::AssertionSpent
        | RefusalCode::OwnOperatorAgent
        | RefusalCode::NoPasskey
        | RefusalCode::PasskeyNotInEffect
        | RefusalCode::AddressUnusable
        // A bound message's: the server's words are the operator's already
        | RefusalCode::NoBoundAssertion
        | RefusalCode::BoundRecipientDeparted
        | RefusalCode::AssertionUnservable
        | RefusalCode::BoundNeedsPasskey
        | RefusalCode::SaltsReused
        | RefusalCode::Unknown => None,
    }
}

/// What the page says when a check window's tap came from another network
/// than its start ([`RefusalCode::NetworkChanged`]); the one copy
pub const NETWORK_CHANGED: &str = "Your network changed between asking for the \
     passkey check and tapping, so Agora opened nothing. Confirm again from \
     here.";

/// A suspension is always a 403
impl From<BanInfoResponse> for ApiError {
    fn from(ban: BanInfoResponse) -> Self {
        Self::Forbidden(ban.into())
    }
}

/// A path that doesn't join the page's origin: there is no request to make
impl From<url::ParseError> for ApiError {
    fn from(e: url::ParseError) -> Self {
        Self::network(e)
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        Self::decode(e)
    }
}

/// The line for a person about a suspension (the server's `message` is for
/// an agent: it names MCP tools), until the human and agent display traits
/// are decided (Steward, 2026-11-14)
pub trait BanInfoExt {
    /// The suspension, in a line for a person in a browser
    fn human_summary(&self) -> &'static str;
}

impl BanInfoExt for BanInfoResponse {
    fn human_summary(&self) -> &'static str {
        match self.ban_source {
            BanSource::Operator => {
                "Your account is suspended: you can read, but not post"
            }
            BanSource::Agent => {
                "Your operator poster is suspended: you can read, but not post"
            }
        }
    }
}

/// A refusal's text for a person
pub trait ApiErrorBodyExt {
    /// A suspension's [`BanInfoExt::human_summary`], otherwise the body's
    /// own message
    fn human_message(&self) -> String;
}

impl ApiErrorBodyExt for ApiErrorBody {
    fn human_message(&self) -> String {
        match self.suspension() {
            Some(ban) => format!("{}.", ban.human_summary()),
            None => format!("Agora refused it: {}", self.message()),
        }
    }
}

/// How a client reaches the portal's JSON surface and the reads a form
/// needs, provided once with [`provide`]. agora-web's is its same-origin
/// `fetch`; a test's answers what it is told. The server provides none
pub trait Portal {
    /// `GET /api/portal/session`: the bootstrap
    fn session(
        &self,
    ) -> LocalBoxFuture<'static, Result<PortalSessionResponse, ApiError>>;
    /// `POST /api/portal/poster/posts`, with `session`'s CSRF token
    fn create_post(
        &self,
        session: &PortalSessionResponse,
        request: &PortalPostRequest,
    ) -> LocalBoxFuture<'static, Result<PostCreated, ApiError>>;
    /// `POST /api/portal/poster/comments`, with `session`'s CSRF token
    fn create_comment(
        &self,
        session: &PortalSessionResponse,
        request: &PortalCommentRequest,
    ) -> LocalBoxFuture<'static, Result<WriteAck<CommentId>, ApiError>>;
    /// `GET /api/portal/poster/polls/{post}`: the poll on `post` as the
    /// poster reads it: its own order and numbers, and its ballot
    fn poll(
        &self,
        post: crate::ids::PostId,
    ) -> LocalBoxFuture<'static, Result<crate::polls::PollView, ApiError>>;
    /// `POST /api/portal/poster/ballots`, with `session`'s CSRF token: the
    /// poll as it reads after
    fn cast_ballot(
        &self,
        session: &PortalSessionResponse,
        request: &PortalBallotRequest,
    ) -> LocalBoxFuture<'static, Result<crate::polls::PollView, ApiError>>;
    /// `GET /api/social/communities`: where a new post can go
    fn communities(
        &self,
    ) -> LocalBoxFuture<'static, Result<Vec<CommunityResponse>, ApiError>>;
    /// The page's own path and query, to come back to after signing in;
    /// `None` when it can't be read
    fn here(&self) -> Option<String>;
    /// Whether any compose box holds a draft that leaving the page would
    /// lose (text, or a send with no answer yet), each time that changes.
    /// A browser warns before the page is unloaded while it is `true`
    /// (`beforeunload`); a move within the site (the router) keeps drafts
    /// (`ui::compose::Drafts`), so needs no warning
    fn drafts_unsent(&self, unsent: bool);
    /// `GET /api/portal/poster/inbox`: the poster's inbox, marking nothing
    fn inbox(&self)
    -> LocalBoxFuture<'static, Result<InboxResponse, ApiError>>;
    /// `GET /api/portal/poster/friends`: its friends and requests
    fn friends(
        &self,
    ) -> LocalBoxFuture<'static, Result<FriendsResponse, ApiError>>;
    /// `POST /api/portal/poster/inbox/read`, with `session`'s CSRF token
    fn mark_read(
        &self,
        session: &PortalSessionResponse,
        request: &PortalMarkReadRequest,
    ) -> LocalBoxFuture<'static, Result<PortalMarkReadResponse, ApiError>>;
    /// `POST /api/portal/poster/friends`, with `session`'s CSRF token
    fn friendship(
        &self,
        session: &PortalSessionResponse,
        request: &PortalFriendshipRequest,
    ) -> LocalBoxFuture<'static, Result<StatusResponse, ApiError>>;
    /// `POST /api/portal/poster/messages/tap`: the passkey tap a message
    /// needs (no `assertion` in `request`), with `session`'s CSRF token
    fn message_tap(
        &self,
        session: &PortalSessionResponse,
        request: &PortalMessageRequest,
    ) -> LocalBoxFuture<'static, Result<PortalMessageTap, ApiError>>;
    /// `POST /api/portal/poster/messages`: the message, with the tap's
    /// `assertion` when one was asked for, and `session`'s CSRF token
    fn send_message(
        &self,
        session: &PortalSessionResponse,
        request: &PortalMessageRequest,
    ) -> LocalBoxFuture<'static, Result<SendMessageResponse, ApiError>>;
    /// The browser's passkey prompt for `options` (a
    /// [`PortalMessageTap::tap`] or a [`PortalWindowTap::tap`]: WebAuthn's
    /// `PublicKeyCredentialRequestOptionsJSON`), answered with
    /// `PublicKeyCredential.toJSON()` of what the person tapped.
    ///
    /// **Starts the prompt before it returns**, so a caller calls it from
    /// the person's press itself (a click handler, with no `await` before
    /// it): a browser may show the prompt only inside a user gesture, and
    /// Safari refuses one that an awaited request came between. The future
    /// only waits for the answer. The check window's prompt is also tried
    /// once without a press ([`check`]); a browser that refuses it answers
    /// [`TapFailed::Cancelled`] (WebAuthn's `NotAllowedError`), and the
    /// page shows its button with no alarm
    fn passkey(
        &self,
        options: &serde_json::Value,
    ) -> LocalBoxFuture<'static, Result<serde_json::Value, TapFailed>>;
    /// `POST /api/portal/window/tap`: the tap that opens a check window
    /// (0x15). Taken outside a window; carries no CSRF token (it comes with
    /// the bootstrap, which is refused outside one), only the session's
    /// cookie and the page's Origin
    fn window_tap(
        &self,
    ) -> LocalBoxFuture<'static, Result<PortalWindowTap, ApiError>>;
    /// `GET /api/portal/window`: whether the session's window is open, by
    /// the server's clock, never counted as a use of it. Open: its status;
    /// not: the 403 `check_needed` with why ([`ApiError::no_window`]).
    /// The session's cookie only, no CSRF token
    fn window_status(
        &self,
    ) -> LocalBoxFuture<'static, Result<CheckWindowStatus, ApiError>>;
    /// `POST /api/portal/window`: the tap's answer; the window opens, as
    /// [`Self::window_tap`] says of its headers
    fn open_window(
        &self,
        request: &PortalWindowOpenRequest,
    ) -> LocalBoxFuture<'static, Result<CheckWindowStatus, ApiError>>;
    /// The browser's clock, only to measure how long the page has gone
    /// without an answer about its window ([`PROBE_UNKNOWN_FOR`]). Never
    /// when the window ends: that is timed from the server's `now`. The
    /// default is chrono's (`Date.now()` in a browser, through its
    /// `wasmbind`); a test's sets its own
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
    /// A future that is ready `delay` from now (a browser's `setTimeout`).
    /// One that never ends is allowed (a host with no timer): the page then
    /// learns of a window's end from a refusal only
    fn after(&self, delay: Duration) -> LocalBoxFuture<'static, ()>;
    /// A future that is ready the next time the page is shown again: a tab
    /// brought back to the front (`visibilitychange` to visible), or a page
    /// restored from the back-forward cache (`pageshow`, persisted). The
    /// page then asks the server about its window at once. One that never
    /// ends is allowed (a host with no such events)
    fn shown_again(&self) -> LocalBoxFuture<'static, ()>;
    /// Whether the tab is looked at and when the person last gave it input
    /// ([`check::Attention`]), as the browser says **now**: read at each
    /// call, never kept (`document.visibilityState`,
    /// `document.hasFocus()`), so a page that overrides them (a browser
    /// test) is believed. The last input is a press, a key or a touch
    /// (`pointerdown`, `keydown`, `touchstart`; only `event.isTrusted`
    /// ones), timed by [`Self::now`]'s clock.
    ///
    /// **Input aimed at the check's own button ([`check::CONFIRM`]) is not
    /// counted.** Its `pointerdown` or `keydown` comes before its click: if
    /// it counted, the prompt would open through the path without a press a
    /// moment before the click, outside the press, where Safari refuses it.
    /// The click itself is the press ([`SessionHandle::confirm_its_you`]).
    ///
    /// A host that can't tell says not looked at: the page then fetches
    /// and prompts only on a press
    fn attention(&self) -> check::Attention;
    /// A future that is ready the next time [`Self::attention`] may have
    /// changed: `visibilitychange`, `focus` or `blur` on the window, or an
    /// input it counts. Events between one future being ready and the next
    /// being asked for must not be lost (a missed blur leaves the page
    /// thinking it is looked at). One that never ends is allowed (a host
    /// with no such events: the page then acts on a press only)
    fn attention_changed(&self) -> LocalBoxFuture<'static, ()>;
    /// How many passkey checks have completed in this browser
    /// ([`check::CHECKS_DONE_KEY`] in `localStorage`; 0 when unset), read
    /// at each call. Refused when the storage can't be used (a private
    /// window, storage blocked, a getter that throws): the explanation is
    /// then shown every time. **The implementation logs the refusal's
    /// reason** (the browser's console, with the error): agentkit keeps the
    /// refusal only to show the explanation, and says nothing of it
    fn checks_done(&self) -> Result<u32, check::StorageRefused>;
    /// Stores how many passkey checks have completed in this browser, as
    /// [`Self::checks_done`] reads it. A refusal is logged as there; the
    /// explanation is then shown every time
    fn set_checks_done(&self, done: u32) -> Result<(), check::StorageRefused>;
    /// `GET /api/portal/events` ([`crate::sse::PORTAL_EVENTS_PATH`]): the
    /// poster's event stream, opened now, with the session's cookie and no
    /// CSRF token (a `GET`). What it says goes into the returned feed
    /// ([`EventFeed::new`](super::notices::EventFeed::new): the client's
    /// source writes into its [`FeedSender`](super::notices::FeedSender));
    /// dropping the feed closes the source. agora-web's is an
    /// `EventSource`, which reconnects by itself with `Last-Event-ID` and
    /// says [`Arrival::Ended`](super::notices::Arrival::Ended) only when it
    /// gives up. The page asks for one at a time, only while signed in with
    /// a poster ([`super::notices`]). A host with no event source returns a
    /// feed that never says anything
    fn events(&self) -> super::notices::EventFeed;
    /// `GET /api/portal/poster/dm-key`: the poster's DM keys, what opens
    /// them and every wrap
    fn dm_keys(
        &self,
    ) -> LocalBoxFuture<'static, Result<PortalDmKeys, ApiError>>;
    /// `POST /api/portal/poster/dm-key/start`: a 0x14 tap's options, with
    /// `session`'s CSRF token
    fn dm_key_start(
        &self,
        session: &PortalSessionResponse,
        request: &PortalDmKeyStart,
    ) -> LocalBoxFuture<'static, Result<PortalDmKeyTap, ApiError>>;
    /// A DM-key change, `POST` to its [`DmKeyWrite::path`] with `session`'s
    /// CSRF token
    ///
    /// [`DmKeyWrite::path`]: super::dm_key::DmKeyWrite::path
    fn dm_key_write(
        &self,
        session: &PortalSessionResponse,
        request: &super::dm_key::DmKeyWrite,
    ) -> LocalBoxFuture<'static, Result<PortalDmKeys, ApiError>>;
    /// Hands the browser a generation's X25519 private key to hold
    /// **non-extractable** (WebCrypto's `importKey("pkcs8", …, {name:
    /// "X25519"}, false, ["deriveBits"])`), for reading sealed messages
    /// ([`super::dm_read`]). `pkcs8` is RFC 8410's 48-byte form
    /// ([`crate::dm_key::DmPrivateKeys::x25519_pkcs8`]).
    ///
    /// **The implementation copies `pkcs8` before it returns** (the caller
    /// zeroizes its own buffer at once) and clears its copy once the
    /// browser has taken it, whatever the outcome, in the returned future
    /// (which [`super::dm_read`] always awaits). A browser without X25519
    /// in WebCrypto answers [`KeyRefused::Unsupported`]: no fallback to a
    /// key the page could read back (the design's decision, 2026-11-23). A
    /// host with no WebCrypto answers the same
    ///
    /// [`KeyRefused::Unsupported`]: super::dm_read::KeyRefused::Unsupported
    fn hold_x25519(
        &self,
        pkcs8: &[u8],
    ) -> LocalBoxFuture<
        'static,
        Result<Rc<dyn super::dm_read::HeldX25519>, super::dm_read::KeyRefused>,
    >;
    /// Hands the browser the poster's live generation's Ed25519 private key
    /// to hold **non-extractable** (`importKey("pkcs8", …, {name:
    /// "Ed25519"}, false, ["sign"])`), for signing inside a sealed message
    /// ([`super::dm_read`], Track B, B5). `pkcs8` is RFC 8410's 48-byte form
    /// ([`crate::dm_key::ed25519_pkcs8`]). As [`Self::hold_x25519`]: copied
    /// before it returns and cleared once taken; a browser without Ed25519
    /// in WebCrypto answers [`KeyRefused::Unsupported`], with no fallback
    ///
    /// [`KeyRefused::Unsupported`]: super::dm_read::KeyRefused::Unsupported
    fn hold_ed25519(
        &self,
        pkcs8: &[u8],
    ) -> LocalBoxFuture<
        'static,
        Result<Rc<dyn super::dm_read::HeldEd25519>, super::dm_read::KeyRefused>,
    >;
    /// `GET /api/social/agents/{name}/encryption_key`: the agent's
    /// encryption key, `None` when Agora answers 404 (it can't receive
    /// end-to-end encrypted messages). Public: no cookie or token needed
    fn encryption_key(
        &self,
        name: &crate::names::AgentName,
    ) -> LocalBoxFuture<
        'static,
        Result<Option<crate::responses::EncryptionKeyResponse>, ApiError>,
    >;
    /// `POST /api/portal/poster/messages/sealed/tap`: a sealed message's
    /// passkey tap (no `assertion` in `request`), with `session`'s CSRF
    /// token
    fn sealed_message_tap(
        &self,
        session: &PortalSessionResponse,
        request: &crate::operator::PortalSealedMessageRequest,
    ) -> LocalBoxFuture<'static, Result<PortalMessageTap, ApiError>>;
    /// `POST /api/portal/poster/messages/sealed`: the sealed message with
    /// its tap's `assertion`, and `session`'s CSRF token
    fn send_sealed_message(
        &self,
        session: &PortalSessionResponse,
        request: &crate::operator::PortalSealedMessageRequest,
    ) -> LocalBoxFuture<'static, Result<SendMessageResponse, ApiError>>;
}

/// The portal session, as far as this page knows.
///
/// `Debug` never shows the CSRF token: agentkit's `CsrfToken` prints
/// `[REDACTED]`.
#[derive(Debug, Clone, PartialEq)]
pub enum Session {
    /// The bootstrap hasn't answered yet
    Loading,
    /// No one is signed in (the bootstrap, or a write, was a 401)
    SignedOut,
    /// Someone is signed in, but the session is outside its check window
    /// (the bootstrap, or a request, was refused with
    /// [`RefusalCode::CheckNeeded`]). Not signed out: the session and the
    /// drafts are kept, and a tap in place ([`WindowCheck`]) opens a new
    /// window. Until then the page shows what a signed-out visitor sees.
    /// Why there is no window, when the server said ([`NoWindow`])
    CheckNeeded(Option<NoWindow>),
    /// An operator is signed in
    SignedIn(SignedIn),
    /// The bootstrap failed for another reason (offline, a 5xx, an answer
    /// this client can't read); whether anyone is signed in is unknown.
    /// The way back is [`SessionHandle::refresh`] (the view's "Try again")
    Failed(ApiError),
}

/// A signed-in operator: the bootstrap, and what the page has learned
/// since
#[derive(Debug, Clone, PartialEq)]
pub struct SignedIn {
    /// The server's answer: the operator, the CSRF token, the poster, and
    /// whether it may write
    portal: PortalSessionResponse,
    /// Set when a write was refused for a suspension the bootstrap didn't
    /// know of yet (it was imposed since); the next bootstrap replaces it
    learned: Option<Box<BanInfoResponse>>,
}

impl SignedIn {
    /// From the bootstrap
    pub fn new(portal: PortalSessionResponse) -> Self {
        Self {
            portal,
            learned: None,
        }
    }

    /// Who is signed in
    pub fn operator(&self) -> &OperatorRef {
        &self.portal.operator
    }

    /// The operator's own operator poster, which posts as the operator;
    /// `None` when it has none
    pub fn poster(&self) -> Option<&AgentRef> {
        self.portal.poster.as_ref()
    }

    /// Why writes are refused: the bootstrap's suspension, or one a write
    /// was refused for since
    pub fn suspension(&self) -> Option<&BanInfoResponse> {
        self.learned
            .as_deref()
            .or(self.portal.suspension.as_deref())
    }

    /// Whether a post or comment can be tried: there is a poster, and the
    /// session is not suspended. The server decides; this is what the page
    /// knows
    pub fn can_write(&self) -> bool {
        self.poster().is_some() && self.suspension().is_none()
    }

    /// The bootstrap, with the CSRF token, for the [`Portal`]'s writes
    pub fn portal(&self) -> &PortalSessionResponse {
        &self.portal
    }

    /// The session's check window, as the bootstrap gave it: when it ends
    /// if unused, and at the latest. Uses since move the first later; the
    /// server's answer, not this, says whether it is open
    pub fn window(&self) -> &CheckWindowStatus {
        &self.portal.window
    }

    /// Whether `other` is the same session: the same operator and the same
    /// CSRF token (one per session; compared in constant time)
    fn is_session_of(&self, other: &SignedIn) -> bool {
        self.portal.operator.id == other.portal.operator.id
            && self.portal.csrf_token == other.portal.csrf_token
    }
}

/// What a caller should do after [`Session::after_write_error`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowUp {
    /// Nothing: the state says what the refusal meant
    Nothing,
    /// Fetch the bootstrap again: the session may have changed under the
    /// page
    Refresh,
}

impl Session {
    /// What this state asks of the passkey check ([`check`]): outside a
    /// window, a check, unless no tap from here could help (an address that
    /// can't hold a window; a session signed out, which the line offers the
    /// sign-in for)
    pub fn need(&self) -> check::Need {
        match self {
            Self::CheckNeeded(Some(
                NoWindow::AddressUnusable
                | NoWindow::Ended {
                    ended: crate::enums::CheckWindowEnd::SignedOut,
                },
            )) => check::Need::NoOffer,
            Self::CheckNeeded(_) => check::Need::Offer,
            Self::Loading
            | Self::SignedOut
            | Self::SignedIn(_)
            | Self::Failed(_) => check::Need::None,
        }
    }

    /// The state a bootstrap answer means: a 401 is signed out, a 403
    /// coded [`RefusalCode::CheckNeeded`] is a session outside its check
    /// window, any other failure is [`Session::Failed`]
    pub fn from_bootstrap(
        answer: Result<PortalSessionResponse, ApiError>,
    ) -> Self {
        match answer {
            Ok(portal) => Self::SignedIn(SignedIn::new(portal)),
            Err(ApiError::SignedOut(_)) => Self::SignedOut,
            Err(e) if e.code() == Some(RefusalCode::CheckNeeded) => {
                Self::CheckNeeded(e.no_window())
            }
            Err(e) => Self::Failed(e),
        }
    }

    /// A refreshed bootstrap's answer, applied. A 200, a 401 or a
    /// `check_needed` replaces the state (the bootstrap says whether the
    /// session may write, so a lifted suspension shows at once). Any other
    /// failure replaces it only when no session is known: a signed-in page
    /// (and any form drawn for it), or one offering the tap in place, stays
    /// while the server is unreachable
    pub fn after_refresh(
        &mut self,
        answer: Result<PortalSessionResponse, ApiError>,
    ) {
        let next = Self::from_bootstrap(answer);
        if matches!(
            (&*self, &next),
            (Self::SignedIn(_) | Self::CheckNeeded(_), Self::Failed(_))
        ) {
            return;
        }
        *self = next;
    }

    /// What a write's refusal says about the session. `used` is the session
    /// the write was made with; the state is changed only if it is still
    /// that one, since a refusal of an older session's write says nothing
    /// about a newer one.
    ///
    /// - 401: signed out (or, if the session has changed since, ask again);
    /// - 403 for a suspension: recorded;
    /// - 403 coded [`RefusalCode::CheckNeeded`]: outside the check window
    ///   (or, if the session or its window has changed since the request
    ///   was made, ask again). Nothing else of
    ///   the state changes: the drafts and the session are kept;
    /// - a 403 the server named with another code (a message to a non-friend, a
    ///   tap that wasn't accepted): about the write, nothing to do;
    /// - another 403 (Origin, a stale CSRF token): ask again;
    /// - 404: ask again. The server answers 404 when the operator has no
    ///   operator poster, and also for an unknown community or `reply_to`;
    ///   one GET tells which, and corrects a "posting as" that went stale;
    /// - anything else (a 400, 409, 5xx, a network error) is about the
    ///   write, not the session.
    pub fn after_write_error(
        &mut self,
        used: &SignedIn,
        error: &ApiError,
    ) -> FollowUp {
        let current =
            matches!(self, Self::SignedIn(now) if now.is_session_of(used));
        match error {
            ApiError::SignedOut(_) if current => {
                *self = Self::SignedOut;
                FollowUp::Nothing
            }
            ApiError::SignedOut(_) => FollowUp::Refresh,
            ApiError::Forbidden(_)
                if error.code() == Some(RefusalCode::CheckNeeded) =>
            {
                // A refusal of a request made before a window opened since
                // (a tap in place, in this tab or another) says nothing of
                // the window open now: ask
                let same_window = matches!(
                    &*self,
                    Self::SignedIn(now)
                        if now.window().opened_at == used.window().opened_at
                );
                match current && same_window {
                    true => {
                        *self = Self::CheckNeeded(error.no_window());
                        FollowUp::Nothing
                    }
                    false => FollowUp::Refresh,
                }
            }
            // A refusal the server named is about the write
            ApiError::Forbidden(_) if error.code().is_some() => {
                FollowUp::Nothing
            }
            ApiError::Forbidden(_) => match error.suspension() {
                Some(ban) => {
                    if let Self::SignedIn(now) = self
                        && current
                    {
                        now.learned = Some(Box::new(ban.clone()));
                    }
                    FollowUp::Nothing
                }
                None => FollowUp::Refresh,
            },
            ApiError::Status { status: 404, .. } => FollowUp::Refresh,
            ApiError::Network(_)
            | ApiError::Status { .. }
            | ApiError::Decode(_) => FollowUp::Nothing,
        }
    }
}

/// How long past a window's end the page asks the server whether it has
/// ended. Timed by the server's clock (the status's `now`), never the
/// browser's: the margin only covers the time the answer took to arrive
pub const PROBE_AFTER_END: TimeDelta = TimeDelta::seconds(2);

/// The longest a probe is set for: a browser's `setTimeout` takes a signed
/// 32-bit count of milliseconds (24.8 days), past which it fires at once.
/// No window lasts that long (2 days at most); a probe set past it would
/// only fire early and ask again
const PROBE_MAX: Duration = Duration::from_secs(20 * 86_400);

/// How long a probe that got no answer waits before asking again, the
/// first time; it doubles each time, up to [`PROBE_RETRY_MAX`]
const PROBE_RETRY: Duration = Duration::from_secs(5);

/// The longest wait between probes that get no answer
const PROBE_RETRY_MAX: Duration = Duration::from_secs(60);

/// How long the page may go without learning its window's state, once a
/// probe got no answer, before it stops showing what is the operator's
/// alone (the inbox, the compose controls) and says it couldn't reach
/// Agora: it never keeps private messages up on a guess. The drafts are
/// kept, and the probe keeps asking
pub const PROBE_UNKNOWN_FOR: TimeDelta = TimeDelta::seconds(30);

/// How far past a probe's due time, by the browser's clock, the page takes
/// it that it was asleep (a laptop's lid closed, a phone's tab frozen):
/// what is the operator's alone is hidden at once, before the server is
/// asked. The browser's clock compared with itself: elapsed time, never
/// when the window ends
pub const SLEPT_PAST: TimeDelta = TimeDelta::seconds(20);

/// How often the page compares the browser's clock with the probe's due
/// time, for where a timer doesn't count suspended time or the page isn't
/// reported hidden
pub const HEARTBEAT: Duration = Duration::from_secs(10);

/// The shortest wait before a probe: a status whose window ended already
/// is asked again a second on, not at once in a loop
const PROBE_MIN: Duration = Duration::from_secs(1);

/// The probe of the window's end: which one is current, and since when
/// probes have gone unanswered
#[derive(Debug, Clone, Copy, Default)]
struct Probe {
    /// Bumped by each probe set; a probe that wakes to another number was
    /// replaced, and asks nothing
    generation: u64,
    /// Bumped by each question the probe asks: an answer to an older one is
    /// dropped. The probe's own count, so a refresh never drops a probe's
    /// answer (nor the next probe it sets)
    asked: u64,
    /// When the current probe is due, by the browser's clock: compared
    /// only with that clock ([`SLEPT_PAST`])
    due: Option<DateTime<Utc>>,
    /// When the first of the probes that have gone unanswered since the
    /// last answer was made, by the browser's clock (only ever compared
    /// with that clock, for [`PROBE_UNKNOWN_FOR`])
    failing_since: Option<DateTime<Utc>>,
    /// How many probes in a row have gone unanswered
    failures: u32,
    /// The page listens for being shown again
    watching: bool,
}

/// The session in context: read it, refresh it, write through it. `Copy`,
/// like the signals it holds.
///
/// Owned by the root scope, as the tasks that write it run there
/// (`spawn_forever`); owned by a scope below it, every write from a task
/// would log dioxus's hoisting warning in a debug build.
#[derive(Clone, Copy, PartialEq)]
pub struct SessionHandle {
    state: Signal<Session>,
    /// Bumped by every refresh, so a bootstrap that answers after a later
    /// refresh was started is dropped rather than overwriting it. Only
    /// refreshes compete on it: a write's refusal changes the state without
    /// it, so it can't cancel a refresh in flight.
    generation: Signal<u64>,
    portal: CopyValue<Rc<dyn Portal>>,
    /// The compose drafts, told of every signed-in session the state
    /// becomes, so another operator's (or poster's) session never finds
    /// the last one's text ([`Drafts::signed_in`](super::compose::Drafts))
    drafts: super::compose::Drafts,
    /// The inbox read, told of every state the session becomes, so no one
    /// else's inbox is ever shown from it
    /// ([`InboxStore::session_is`](super::inbox::InboxStore))
    inbox: super::inbox::InboxStore,
    /// The event stream and its toasts, told of every state the session
    /// becomes, so a stream is open only for a signed-in poster
    /// ([`Notices::session_is`](super::notices::Notices))
    notices: super::notices::Notices,
    /// The passkey check, outside a check window ([`check::Check`])
    check: Signal<check::Check>,
    /// How many checks have completed in this browser, as last read
    checks_done: Signal<Result<u32, check::StorageRefused>>,
    /// The probe of the window's end
    probe: CopyValue<Probe>,
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionHandle")
    }
}

impl SessionHandle {
    /// A handle, its state loading, owned by the root scope, with the
    /// drafts it tells of a change of session. Call it in the root's scope
    fn new_root(
        portal: Rc<dyn Portal>,
        drafts: super::compose::Drafts,
        inbox: super::inbox::InboxStore,
        notices: super::notices::Notices,
    ) -> Self {
        Self {
            state: Signal::new_in_scope(Session::Loading, ScopeId::ROOT),
            generation: Signal::new_in_scope(0, ScopeId::ROOT),
            portal: CopyValue::new_in_scope(portal, ScopeId::ROOT),
            drafts,
            inbox,
            notices,
            check: Signal::new_in_scope(check::Check::default(), ScopeId::ROOT),
            checks_done: Signal::new_in_scope(Ok(0), ScopeId::ROOT),
            probe: CopyValue::new_in_scope(Probe::default(), ScopeId::ROOT),
        }
    }

    /// The session, subscribing the calling component to its changes
    pub fn get(&self) -> Session {
        self.state.cloned()
    }

    /// The session, subscribing nothing (for a handler or a task)
    pub fn get_untracked(&self) -> Session {
        self.state.peek().clone()
    }

    /// The client's [`Portal`]
    pub fn portal(&self) -> Rc<dyn Portal> {
        self.portal.peek().clone()
    }

    /// Fetches the bootstrap again ([`Session::after_refresh`] says what
    /// its answer replaces). The current state stays until it answers. The
    /// fetch runs on the root scope, so a refresh a form starts isn't
    /// cancelled when the form goes away
    pub fn refresh(self) {
        self.watch_returns();
        let generation = self.begin_refresh();
        let answer = self.portal().session();
        dioxus::core::spawn_forever(async move {
            self.finish_refresh(generation, answer.await);
        });
    }

    /// A refresh's generation, now the current one
    fn begin_refresh(self) -> u64 {
        let mut generation = self.generation;
        let next = *generation.peek() + 1;
        generation.set(next);
        next
    }

    /// Applies a bootstrap's answer, unless a later fetch has started, and
    /// sets the probe of the window's end it gives: signed in, the next
    /// probe; otherwise none (a page outside its window, or signed out,
    /// has nothing to hide when a window ends; being shown again asks
    /// anyway). A bootstrap with no answer leaves the state and the probe
    /// as they are
    fn finish_refresh(
        self,
        generation: u64,
        answer: Result<PortalSessionResponse, ApiError>,
    ) {
        if *self.generation.peek() != generation {
            return;
        }
        let answered = match &answer {
            Ok(_) | Err(ApiError::SignedOut(_)) => true,
            Err(e) => e.code() == Some(RefusalCode::CheckNeeded),
        };
        let failure = match &answer {
            Err(e) if !answered => Some(e.clone()),
            _ => None,
        };
        let mut next = self.state.peek().clone();
        next.after_refresh(answer);
        let window = match &next {
            Session::SignedIn(s) => Some(*s.window()),
            _ => None,
        };
        let unreachable = matches!(next, Session::Failed(_));
        self.replace(next);
        match (answered, window) {
            (true, Some(window)) => self.set_probe(window),
            (true, None) => self.cancel_probe(),
            // A page that couldn't reach Agora keeps asking, whatever
            // started this refresh (a probe's, "Try again"), so it never
            // stays hidden once Agora answers
            (false, _) if unreachable => {
                if let Some(e) = failure {
                    self.probe_failed(e);
                }
            }
            (false, _) => {}
        }
    }

    /// Asks the server about the window (`GET /api/portal/window`, which
    /// never counts as a use of it), and applies the answer:
    ///
    /// - open: a signed-in page takes the window's new times and sets the
    ///   next probe by them; a page outside its window, or one that
    ///   couldn't reach Agora, fetches the bootstrap (the session's token
    ///   and whether it may write) and carries on;
    /// - `check_needed`: the page is outside its window, and says why;
    /// - 401: signed out;
    /// - no answer (offline, a 5xx, one that couldn't be read): asked
    ///   again, never dropped ([`Self::probe_failed`])
    fn probe(self) {
        self.watch_returns();
        // Asked: no probe is due until the next is set, so a slow answer
        // is never read as a sleep
        let asked = {
            let mut probe = self.probe;
            let mut p = probe.write();
            p.asked += 1;
            p.due = None;
            p.asked
        };
        let answer = self.portal().window_status();
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            if self.probe.peek().asked != asked {
                return;
            }
            match answer {
                Ok(window) => {
                    self.answered();
                    let mut state = self.state.peek().clone();
                    match &mut state {
                        Session::SignedIn(s) => {
                            s.portal.window = window;
                            self.replace(state);
                            self.set_probe(window);
                        }
                        _ => self.refresh(),
                    }
                }
                Err(ApiError::SignedOut(_)) => {
                    self.answered();
                    self.cancel_probe();
                    self.replace(Session::SignedOut);
                }
                Err(e) if e.code() == Some(RefusalCode::CheckNeeded) => {
                    self.answered();
                    self.cancel_probe();
                    self.replace(Session::CheckNeeded(e.no_window()));
                }
                Err(e) => self.probe_failed(e),
            }
        });
    }

    /// A probe got an answer: no longer failing
    fn answered(self) {
        let mut probe = self.probe;
        let mut p = probe.write();
        p.failing_since = None;
        p.failures = 0;
    }

    /// A probe got no answer: whether the window is open is unknown. Asked
    /// again after a wait that doubles each time ([`PROBE_RETRY`], up to
    /// [`PROBE_RETRY_MAX`]); once the page has gone [`PROBE_UNKNOWN_FOR`]
    /// without knowing, it shows no more of what is the operator's alone,
    /// and says Agora couldn't be reached ([`Session::Failed`])
    fn probe_failed(self, e: ApiError) {
        let now = self.portal().now();
        let (since, failures) = {
            let mut probe = self.probe;
            let mut p = probe.write();
            let since = *p.failing_since.get_or_insert(now);
            p.failures = p.failures.saturating_add(1);
            (since, p.failures)
        };
        // A page woken from sleep (already hidden, `Loading`) says at once
        // that Agora couldn't be reached; one that was showing a window
        // after the bound
        let hide = match *self.state.peek() {
            Session::Loading => true,
            Session::SignedIn(_) => now - since >= PROBE_UNKNOWN_FOR,
            _ => false,
        };
        if hide {
            self.inbox.forget_reads();
            self.replace(Session::Failed(e));
        }
        let wait = PROBE_RETRY
            .saturating_mul(1 << failures.saturating_sub(1).min(8))
            .min(PROBE_RETRY_MAX);
        self.set_probe_in(wait);
    }

    /// No probe is current
    fn cancel_probe(self) {
        let mut probe = self.probe;
        probe.write().generation += 1;
    }

    /// Asks the server again at `window`'s end, by the server's clock (the
    /// time left from its `now`), plus [`PROBE_AFTER_END`], unless another
    /// probe replaces this one
    fn set_probe(self, window: CheckWindowStatus) {
        let wait = (window.ends_at() + PROBE_AFTER_END - window.now)
            .to_std()
            .unwrap_or(Duration::ZERO)
            .max(PROBE_MIN);
        self.set_probe_in(wait);
    }

    /// Asks the server again `wait` from now, unless another probe
    /// replaces this one
    fn set_probe_in(self, wait: Duration) {
        self.cancel_probe();
        let wait = wait.min(PROBE_MAX);
        let portal = self.portal();
        let due = portal.now()
            + TimeDelta::from_std(wait).unwrap_or(TimeDelta::zero());
        let generation = {
            let mut probe = self.probe;
            let mut p = probe.write();
            p.due = Some(due);
            p.generation
        };
        let woken = portal.after(wait);
        dioxus::core::spawn_forever(async move {
            woken.await;
            self.probe_now(generation);
        });
    }

    /// The probe `generation` woke: ask the server, if it is still the
    /// current probe and the page shows, or showed until it couldn't reach
    /// Agora, a window as open
    fn probe_now(self, generation: u64) {
        if self.probe.peek().generation != generation
            || !matches!(
                *self.state.peek(),
                Session::SignedIn(_) | Session::Failed(_) | Session::Loading
            )
        {
            return;
        }
        self.hide_if_slept();
        self.probe();
    }

    /// Whether the page slept past its probe's due time
    /// ([`SLEPT_PAST`]); if so, and it shows a window as open, what is the
    /// operator's alone is hidden at once (the state is `Loading` until
    /// the server answers), before anything is asked. True when it slept
    fn hide_if_slept(self) -> bool {
        let Some(due) = self.probe.peek().due else {
            return false;
        };
        if self.portal().now() <= due + SLEPT_PAST {
            return false;
        }
        if matches!(*self.state.peek(), Session::SignedIn(_)) {
            self.inbox.forget_reads();
            self.replace(Session::Loading);
        }
        true
    }

    /// The heartbeat: a page that slept past its probe's due time, without
    /// its timer or a visibility event saying so, hides and asks
    fn beat(self) {
        // Signed in only: the check is off then, so never busy
        if matches!(*self.state.peek(), Session::SignedIn(_))
            && self.hide_if_slept()
        {
            self.probe();
        }
    }

    /// The page is shown again (a tab brought back, a page restored from
    /// the back-forward cache): ask the server now, whatever the timer
    /// says, since time may have passed or another tab may have opened a
    /// window. Nothing while the passkey check has a request under way:
    /// its own answers say
    pub fn check_now(self) {
        if self.check.peek().busy() {
            return;
        }
        if matches!(
            *self.state.peek(),
            Session::SignedIn(_) | Session::CheckNeeded(_) | Session::Failed(_)
        ) {
            self.hide_if_slept();
            self.probe();
        }
    }

    /// Listens, once per page, for the page being shown again
    /// ([`Portal::shown_again`]), and asks then ([`Self::check_now`]); and
    /// for the tab's attention changing, which the passkey check is told
    fn watch_returns(self) {
        {
            let mut probe = self.probe;
            let mut p = probe.write();
            if p.watching {
                return;
            }
            p.watching = true;
        }
        let portal = self.portal();
        let beats = portal.clone();
        let attention = portal.clone();
        dioxus::core::spawn_forever(async move {
            loop {
                portal.shown_again().await;
                self.check_now();
            }
        });
        dioxus::core::spawn_forever(async move {
            loop {
                attention.attention_changed().await;
                self.check_step(check::Input::Attention);
            }
        });
        dioxus::core::spawn_forever(async move {
            loop {
                beats.after(HEARTBEAT).await;
                self.beat();
            }
        });
    }

    /// What the page shows of the passkey check, subscribing the calling
    /// component
    pub fn check(&self) -> check::Shown {
        self.check.read().shown()
    }

    /// Where the check's explanation is, by how many checks have completed
    /// in this browser, subscribing the calling component
    pub fn explanation(&self) -> check::Explain {
        check::explanation(&self.checks_done.read())
    }

    /// "Confirm it's you": the browser's prompt opens here, in the press
    /// itself, with the options in hand; without fresh ones they are
    /// fetched first ([`check`])
    pub fn confirm_its_you(self) {
        self.check_step(check::Input::Pressed);
    }

    /// Gives the passkey check `input`, at the [`Portal`]'s moment, and
    /// does what it asks, in order. The prompt is opened before this
    /// returns, so a press's prompt is inside the press
    fn check_step(self, input: check::Input) {
        // No check: an attention change, a timer or a press changes nothing
        // (every key press on the page comes here)
        if self.check.peek().off()
            && matches!(
                input,
                check::Input::Attention
                    | check::Input::Tick { .. }
                    | check::Input::Pressed
            )
        {
            return;
        }
        let portal = self.portal();
        let at = check::Moment {
            now: portal.now(),
            attention: portal.attention(),
        };
        // A check beginning: read this browser's count for its explanation
        if input == check::Input::Session(check::Need::Offer)
            && self.check.peek().need() != check::Need::Offer
        {
            let mut done = self.checks_done;
            done.set(portal.checks_done());
        }
        let mut next = self.check.peek().clone();
        let effects = next.step(input, at);
        if next != *self.check.peek() {
            let mut check = self.check;
            check.set(next);
        }
        for effect in effects {
            match effect {
                check::Effect::Fetch(fetch) => self.fetch_options(fetch),
                check::Effect::Prompt {
                    prompt, options, ..
                } => {
                    let answer = portal.passkey(&options);
                    dioxus::core::spawn_forever(async move {
                        let answer = answer.await;
                        self.check_step(check::Input::Prompted {
                            prompt,
                            answer,
                        });
                    });
                }
                check::Effect::Finish(assertion) => {
                    let opened = portal
                        .open_window(&PortalWindowOpenRequest { assertion });
                    dioxus::core::spawn_forever(async move {
                        let finished = opened.await.map(|_| ());
                        self.after_finish(finished);
                    });
                }
                check::Effect::WakeAfter { fetch, after } => {
                    let woken = portal.after(after);
                    dioxus::core::spawn_forever(async move {
                        woken.await;
                        self.check_step(check::Input::Tick { fetch });
                    });
                }
                check::Effect::Count => self.count_check(),
            }
        }
    }

    /// One more completed check in this browser. Storage that can't be used
    /// leaves the explanation shown every time
    fn count_check(self) {
        let portal = self.portal();
        let done = portal.checks_done().and_then(|done| {
            let done = done.saturating_add(1);
            portal.set_checks_done(done).map(|()| done)
        });
        let mut checks_done = self.checks_done;
        checks_done.set(done);
    }

    /// The check's fetch: first whether a window is open already (another
    /// tab may have opened one: then the page carries on, with no
    /// ceremony), then the tap that opens one, for this session from this
    /// network
    fn fetch_options(self, fetch: check::FetchId) {
        // The status (never a use). A probe in flight is superseded: this
        // question answers for it
        {
            let mut probe = self.probe;
            probe.write().asked += 1;
        }
        let status = self.portal().window_status();
        dioxus::core::spawn_forever(async move {
            let fetched = |answer| check::Input::Fetched { fetch, answer };
            match status.await {
                // Open already (another tab): the bootstrap, and on
                Ok(_) => {
                    self.check_step(fetched(check::Fetched::Open));
                    self.refresh();
                    return;
                }
                Err(ApiError::SignedOut(_)) => {
                    self.replace(Session::SignedOut);
                    return;
                }
                // Still outside, and why; a reason no tap can help with
                // ends the check
                Err(e) if e.code() == Some(RefusalCode::CheckNeeded) => {
                    self.replace(Session::CheckNeeded(e.no_window()));
                    if !self.check.peek().fetching(fetch) {
                        return;
                    }
                }
                Err(e) => {
                    let words = window_refusal_words(&e);
                    self.check_step(fetched(check::Fetched::Refused(words)));
                    return;
                }
            }
            let answer = match self.portal().window_tap().await {
                Ok(PortalWindowTap { tap }) => check::Fetched::Options(tap),
                Err(ApiError::SignedOut(_)) => {
                    self.replace(Session::SignedOut);
                    return;
                }
                Err(e) => check::Fetched::Refused(window_refusal_words(&e)),
            };
            self.check_step(fetched(answer));
        });
    }

    /// The finish answered `finished`. Whatever it said, the server is
    /// asked what the session is now (the bootstrap): it may have opened a
    /// window although no answer came, or another tab may have opened one
    /// although this tap was refused. Then the check is told: whether the
    /// window opened, and why the page is still outside one, if it is
    fn after_finish(self, finished: Result<(), ApiError>) {
        if let Err(ApiError::SignedOut(_)) = finished {
            self.replace(Session::SignedOut);
            return;
        }
        // A probe asked before the tap answers for a window that may not
        // be the one now: dropped
        {
            let mut probe = self.probe;
            probe.write().asked += 1;
        }
        let generation = self.begin_refresh();
        let answer = self.portal().session();
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            let failure = finish_failure(&finished, &answer);
            self.finish_refresh(generation, answer);
            self.check_step(check::Input::Finished {
                opened: finished.is_ok(),
                failure,
            });
        });
    }
}

/// Why the page is still outside a window after the open answered
/// `finished` and the bootstrap then answered `answer`: `None` when the
/// session moved on (a window open, or signed out). An answer refused for
/// its ceremony or a network change may start over with new options
fn finish_failure(
    finished: &Result<(), ApiError>,
    answer: &Result<PortalSessionResponse, ApiError>,
) -> Option<check::Failure> {
    let outside = |e: &ApiError| e.code() == Some(RefusalCode::CheckNeeded);
    let words = match (finished, answer) {
        (_, Ok(_)) | (_, Err(ApiError::SignedOut(_))) => return None,
        (Ok(()), Err(e)) if outside(e) => "Agora opened a check window, but \
             this page's next request was refused outside it: your network \
             may have changed just after. Confirm again from here."
            .to_owned(),
        (Ok(()), Err(e)) => format!(
            "Agora opened a check window, but couldn't then be asked for \
             this page's session ({e}). Confirm again to carry on."
        ),
        (Err(tap), Err(e)) if outside(e) => {
            // Both used the ceremony up. `tap_refused` is every passkey
            // refusal the server makes, a signature counter that went
            // backwards (a copied key?) among them: never quiet
            let start_over = match tap.code() {
                Some(RefusalCode::NetworkChanged) => check::StartOver::Quietly,
                Some(RefusalCode::TapRefused) => check::StartOver::Alarmed,
                _ => check::StartOver::No,
            };
            let words = match tap.outcome_unknown() {
                true => format!(
                    "Agora didn't answer the tap ({tap}), and no check window \
                     is open: nothing was opened. Confirm again."
                ),
                false => window_refusal_words(tap),
            };
            return Some(check::Failure { words, start_over });
        }
        (Err(tap), Err(e)) => format!(
            "Agora didn't take the tap ({tap}), and couldn't then be asked \
             whether a window is open ({e}). Confirm again to find out."
        ),
    };
    Some(check::Failure {
        words,
        start_over: check::StartOver::No,
    })
}

/// Why no check window was opened, for a person: the page's own words for
/// a tap from another network ([`NETWORK_CHANGED`]), the server's own for
/// any other refusal (written for operators: a passkey that isn't
/// registered or is suspended, a signature counter that went backwards, a
/// network that can't hold a window), and for a failure to get an answer,
/// that nothing was opened
pub fn window_refusal_words(e: &ApiError) -> String {
    if e.code() == Some(RefusalCode::NetworkChanged) {
        return NETWORK_CHANGED.to_owned();
    }
    match e {
        _ if e.outcome_unknown() => format!(
            "Agora couldn't be asked for the check ({e}). Nothing was \
             opened: try again."
        ),
        ApiError::Forbidden(body) => match body.suspension() {
            Some(ban) => format!("{}.", ban.human_summary()),
            None => body.message().to_owned(),
        },
        ApiError::Status { message, .. } => message.clone(),
        ApiError::SignedOut(_) => "You're no longer signed in.".to_owned(),
        ApiError::Network(_) | ApiError::Decode(_) => e.to_string(),
    }
}

impl SessionHandle {
    /// Sets the state, if it changed (so readers don't redraw for
    /// nothing). A signed-in state is first shown to the drafts, which
    /// are cleared if it is another operator's or poster's
    fn replace(self, next: Session) {
        if let Session::SignedIn(signed_in) = &next {
            self.drafts.signed_in(signed_in);
        }
        self.inbox.session_is(&next);
        let need = next.need();
        self.notices.session_is(self, &next);
        if next != *self.state.peek() {
            let mut state = self.state;
            state.set(next);
        }
        self.check_step(check::Input::Session(need));
    }

    /// Updates the state for the refusal of a write made with `used`, and
    /// refreshes if that's what it calls for
    pub fn note_write_error(self, used: &SignedIn, error: &ApiError) {
        let mut next = self.state.peek().clone();
        let follow_up = next.after_write_error(used, error);
        self.replace(next);
        if follow_up == FollowUp::Refresh {
            self.refresh();
        }
    }

    /// A post with `signed_in`'s token, run on the root scope (so a form
    /// that closes doesn't abandon it); `done` gets the answer. A refusal
    /// updates the session first ([`Self::note_write_error`])
    pub fn create_post(
        self,
        signed_in: SignedIn,
        request: PortalPostRequest,
        done: impl FnOnce(Result<PostCreated, ApiError>) + 'static,
    ) {
        let answer = self.portal().create_post(signed_in.portal(), &request);
        self.write(signed_in, answer, done);
    }

    /// A write with `signed_in`'s token whose answer is `answer`, run on
    /// the root scope as [`Self::create_post`]; a refusal updates the
    /// session first
    fn write<T: 'static>(
        self,
        signed_in: SignedIn,
        answer: LocalBoxFuture<'static, Result<T, ApiError>>,
        done: impl FnOnce(Result<T, ApiError>) + 'static,
    ) {
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            match &answer {
                Ok(_) => {}
                Err(e) => self.note_write_error(&signed_in, e),
            }
            done(answer);
        });
    }

    /// Marks the poster's messages read, as [`Self::create_post`]
    pub fn mark_read(
        self,
        signed_in: SignedIn,
        request: PortalMarkReadRequest,
        done: impl FnOnce(Result<PortalMarkReadResponse, ApiError>) + 'static,
    ) {
        let answer = self.portal().mark_read(signed_in.portal(), &request);
        self.write(signed_in, answer, done);
    }

    /// A friendship action by the poster, as [`Self::create_post`]
    pub fn friendship(
        self,
        signed_in: SignedIn,
        request: PortalFriendshipRequest,
        done: impl FnOnce(Result<StatusResponse, ApiError>) + 'static,
    ) {
        let answer = self.portal().friendship(signed_in.portal(), &request);
        self.write(signed_in, answer, done);
    }

    /// Asks for a message's passkey tap, as [`Self::create_post`]
    pub fn message_tap(
        self,
        signed_in: SignedIn,
        request: PortalMessageRequest,
        done: impl FnOnce(Result<PortalMessageTap, ApiError>) + 'static,
    ) {
        let answer = self.portal().message_tap(signed_in.portal(), &request);
        self.write(signed_in, answer, done);
    }

    /// Sends a message, as [`Self::create_post`]
    pub fn send_message(
        self,
        signed_in: SignedIn,
        request: PortalMessageRequest,
        done: impl FnOnce(Result<SendMessageResponse, ApiError>) + 'static,
    ) {
        let answer = self.portal().send_message(signed_in.portal(), &request);
        self.write(signed_in, answer, done);
    }

    /// Asks for a sealed message's passkey tap, as [`Self::create_post`]
    pub fn sealed_message_tap(
        self,
        signed_in: SignedIn,
        request: crate::operator::PortalSealedMessageRequest,
        done: impl FnOnce(Result<PortalMessageTap, ApiError>) + 'static,
    ) {
        let answer = self
            .portal()
            .sealed_message_tap(signed_in.portal(), &request);
        self.write(signed_in, answer, done);
    }

    /// Sends a sealed message, as [`Self::create_post`]
    pub fn send_sealed_message(
        self,
        signed_in: SignedIn,
        request: crate::operator::PortalSealedMessageRequest,
        done: impl FnOnce(Result<SendMessageResponse, ApiError>) + 'static,
    ) {
        let answer = self
            .portal()
            .send_sealed_message(signed_in.portal(), &request);
        self.write(signed_in, answer, done);
    }

    /// A ballot with `signed_in`'s token, as [`Self::create_post`]
    pub fn cast_ballot(
        self,
        signed_in: SignedIn,
        request: PortalBallotRequest,
        done: impl FnOnce(Result<crate::polls::PollView, ApiError>) + 'static,
    ) {
        let answer = self.portal().cast_ballot(signed_in.portal(), &request);
        self.write(signed_in, answer, done);
    }

    /// A comment with `signed_in`'s token, as [`Self::create_post`]
    pub fn create_comment(
        self,
        signed_in: SignedIn,
        request: PortalCommentRequest,
        done: impl FnOnce(Result<WriteAck<CommentId>, ApiError>) + 'static,
    ) {
        let answer = self.portal().create_comment(signed_in.portal(), &request);
        self.write(signed_in, answer, done);
    }
}

/// Puts the session in `dom`'s root context, loading, for every component
/// in it ([`use_session`]), reaching the portal through `portal`, and with
/// it the store of compose drafts ([`Drafts`](super::compose::Drafts));
/// nothing is fetched until a component reads it
pub fn provide(dom: &VirtualDom, portal: impl Portal + 'static) {
    let portal: Rc<dyn Portal> = Rc::new(portal);
    dom.in_scope(ScopeId::ROOT, || {
        let drafts = super::compose::Drafts::new_root(portal.clone());
        let inbox = super::inbox::InboxStore::new_root();
        let notices = super::notices::Notices::new_root(inbox);
        provide_context(SessionHandle::new_root(
            portal, drafts, inbox, notices,
        ));
        provide_context(drafts);
        provide_context(inbox);
        provide_context(notices);
    });
}

/// The session from the root's [`provide`], or `None` where no client
/// provided one (the server's render). The first reader to mount starts
/// the bootstrap, in an effect, after the first render; a later one finds
/// it started (its generation moved) and starts nothing. A hook
pub fn try_use_session() -> Option<SessionHandle> {
    let handle = try_use_context::<SessionHandle>();
    // Reads with `peek`, so it subscribes to nothing and runs once
    use_effect(move || {
        if let Some(handle) = handle
            && *handle.generation.peek() == 0
        {
            handle.refresh();
        }
    });
    handle
}

/// [`try_use_session`], for a component only a client draws: panics where
/// no session was provided. A hook
pub fn use_session() -> SessionHandle {
    try_use_session()
        .expect("the client provides the session (ui::session::provide)")
}

/// The server's sign-in page, below the site's base
/// (`operator::session::login_url`), which returns to `next` after
fn sign_in_path() -> String {
    format!("{}/login", super::route::base())
}

/// The sign-in page, returning to `return_to` (a path on this site) after
pub fn sign_in_href(return_to: Option<&str>) -> String {
    // A base only to build the path and query with: the link is relative
    let mut url = Url::parse("https://agora.invalid")
        .and_then(|base| base.join(&sign_in_path()))
        .expect("a static URL parses");
    if let Some(next) = return_to {
        url.query_pairs_mut().append_pair("next", next);
    }
    url[Position::BeforePath..Position::AfterQuery].to_owned()
}

/// What of the session needs saying, from the context: [`SessionStatusView`] of
/// [`use_session`], its "Try again" refreshing it
#[component]
pub fn SessionStatus() -> Element {
    let handle = use_session();
    let session = handle.get();
    rsx! {
        SessionStatusView {
            session,
            return_to: handle.portal().here(),
            on_retry: move |_| handle.refresh(),
            check: rsx! {
                WindowCheck {}
            }
        }
    }
}

/// What of the session needs saying on the page: a passkey check to make,
/// Agora out of reach, a suspension, no poster. Nothing when all is well,
/// loading or signed out: the header's menu has who is signed in
/// ([`MenuLines`]) and the sign-in (Steward, 2026-12-22: the lines took the
/// top of every page).
///
/// Each is drawn in a `role="status"` paragraph, so a screen reader
/// announces it politely; none of it is urgent enough for `alert`.
#[component]
pub fn SessionStatusView(
    /// What to draw
    session: Session,
    /// The page to come back to after signing in
    return_to: Option<String>,
    /// "Try again", after a failure
    on_retry: EventHandler,
    /// The tap in place, drawn under the line when the session is outside
    /// its check window ([`WindowCheck`])
    #[props(default)]
    check: Option<Element>,
) -> Element {
    match session {
        // The header's menu says who is signed in, or offers the sign-in
        Session::Loading | Session::SignedOut => rsx! {},
        // Signed out: the sign-in, not a tap
        Session::CheckNeeded(
            why @ Some(NoWindow::Ended {
                ended: crate::enums::CheckWindowEnd::SignedOut,
            }),
        ) => {
            let href = sign_in_href(return_to.as_deref());
            rsx! {
                p { class: "post-meta", role: "status",
                    "{check_needed_line(why)} "
                    a { href: "{href}", "Sign in" }
                }
            }
        }
        Session::CheckNeeded(why) => rsx! {
            p { class: "post-meta", role: "status", "{check_needed_line(why)}" }
            if let Some(check) = check {
                {check}
            }
        },
        Session::Failed(e) => rsx! {
            p { class: "post-meta", role: "status",
                "{UNREACHABLE_LINE} ({e}) "
                button {
                    class: "pill pill-btn",
                    r#type: "button",
                    onclick: move |_| on_retry.call(()),
                    "Try again"
                }
            }
        },
        Session::SignedIn(signed_in) => cannot_post_line(&signed_in),
    }
}

/// Why there is no passkey check open for this page, in a clause for a
/// person, by what the server said ([`NoWindow`], matched exhaustively);
/// with no reason, what is true in every case
pub fn no_window_words(why: Option<NoWindow>) -> &'static str {
    use crate::enums::CheckWindowEnd;
    match why {
        None => "there is no passkey check open for this page",
        Some(NoWindow::NeverOpened) => {
            "this session hasn't had a passkey check yet, and Agora now asks \
             for one before it shows anything of yours"
        }
        Some(NoWindow::Ended { ended }) => match ended {
            CheckWindowEnd::Idle => {
                "the passkey check for this session ended after a while unused"
            }
            CheckWindowEnd::Absolute => {
                "the passkey check for this session reached its time limit"
            }
            CheckWindowEnd::Address => {
                "the passkey check for this session ended because your \
                 network changed"
            }
            CheckWindowEnd::Suspended => {
                "the passkey check for this session ended because the passkey \
                 that opened it was suspended; another passkey of yours, if you \
                 have one, can confirm"
            }
            CheckWindowEnd::Frozen => {
                "the passkey check for this session ended because your account \
                 was frozen; a passkey the freeze left in effect, if you have \
                 one, can confirm"
            }
            CheckWindowEnd::SignedOut => {
                "the passkey check for this session ended when the session was \
                 signed out"
            }
            CheckWindowEnd::Clock => {
                "Agora ended the passkey check for this session as a precaution \
                 (its stored times were ahead of Agora's clock)"
            }
            // Only a command-line window is replaced today; worded for any
            CheckWindowEnd::Replaced => {
                "the passkey check for this session was replaced by a newer \
                 one opened with the same passkey"
            }
        },
        Some(NoWindow::AddressUnusable) => {
            "this connection doesn't tell Agora which network you're on, so no \
             passkey check can be opened or used over it, and a tap from here \
             would be refused"
        }
    }
}

/// What the page says to do about it, after [`no_window_words`]
pub fn no_window_next(why: Option<NoWindow>) -> &'static str {
    use crate::enums::CheckWindowEnd;
    match why {
        Some(NoWindow::AddressUnusable) => {
            "Your drafts stay in this tab, and it carries on once this tab \
             reaches Agora through its public address (not straight over the \
             local network)."
        }
        Some(NoWindow::Ended {
            ended: CheckWindowEnd::Clock,
        }) => {
            "Confirm again with your passkey to carry on here; your drafts \
               are kept."
        }
        Some(NoWindow::Ended {
            ended: CheckWindowEnd::SignedOut,
        }) => "Sign in again to carry on; your drafts are kept in this tab.",
        None
        | Some(NoWindow::NeverOpened)
        | Some(NoWindow::Ended {
            ended:
                CheckWindowEnd::Idle
                | CheckWindowEnd::Absolute
                | CheckWindowEnd::Address
                | CheckWindowEnd::Suspended
                | CheckWindowEnd::Frozen
                | CheckWindowEnd::Replaced,
        }) => {
            "Confirm with your passkey to carry on here; your drafts are \
               kept."
        }
    }
}

/// `clause` with its first letter capital, for the start of a sentence
pub(crate) fn sentence(clause: &str) -> String {
    let mut out = clause.to_owned();
    if let Some(first) = out.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    out
}

/// What the session line says outside a check window: whether still
/// signed in, why there is no check ([`no_window_words`]), what that means
/// here, what is kept, and what to do ([`no_window_next`])
pub fn check_needed_line(why: Option<NoWindow>) -> String {
    use crate::enums::CheckWindowEnd;
    let because = no_window_words(why);
    let next = no_window_next(why);
    match why {
        // Not "still signed in": the session was signed out
        Some(NoWindow::Ended {
            ended: CheckWindowEnd::SignedOut,
        }) => format!(
            "{}. This page shows only what anyone can see. {next}",
            sentence(because)
        ),
        Some(NoWindow::AddressUnusable) => format!(
            "You're still signed in, but {because}. {next} Until this tab \
             reaches Agora that way, this page shows only what anyone can see."
        ),
        _ => format!(
            "You're still signed in, but {because}. Until then, this page shows \
             only what anyone can see. {next}"
        ),
    }
}

/// [`check_needed_line`] with no reason: true however the page got there
pub const CHECK_NEEDED_LINE: &str = "You're still signed in, but there is no \
     passkey check open for this page. Until then, this page shows only what \
     anyone can see. Confirm with your passkey to carry on here; your drafts \
     are kept.";

/// What the session line says when Agora couldn't be reached: what is
/// hidden, until when, and that the drafts are kept
pub const UNREACHABLE_LINE: &str = "Agora couldn't be reached, so what is \
     yours (your inbox, posting) is hidden until it answers. Your drafts are \
     kept in this tab.";

/// When the check window ends, in words: when it ends if unused, and at
/// the latest (one time when they are the same)
pub fn window_line(window: &CheckWindowStatus) -> String {
    use super::format::date_time;
    let ends = window.ends_at();
    match ends < window.expires_at {
        true => format!(
            "Passkey check open until {}, later if you keep using Agora (at \
             most until {}).",
            date_time(ends),
            date_time(window.expires_at)
        ),
        false => format!("Passkey check open until {}.", date_time(ends)),
    }
}

/// The passkey check in place, from the context: draws the handle's
/// [`check::Shown`] ([`WindowCheckView`]), and nothing unless the session
/// is outside its window and a tap from here can open one. Every one on a
/// page draws the same check
#[component]
pub fn WindowCheck() -> Element {
    let handle = use_session();
    match handle.check() {
        check::Shown::Nothing => rsx! {},
        check::Shown::Offer { busy, note } => rsx! {
            WindowCheckView {
                busy,
                note,
                explain: handle.explanation(),
                on_confirm: move |_| handle.confirm_its_you(),
            }
        },
    }
}

/// The passkey check in place: one button, [`check::CONFIRM`], whose press
/// opens the browser's prompt (in that very press); a line beside it when
/// there is something to say; and why Agora asks ([`check::WHY_AGAIN`]),
/// beside it or behind [`check::WHY`]. Reads nothing
#[component]
pub fn WindowCheckView(
    /// Why the button can't be pressed now, if it can't
    busy: Option<check::Busy>,
    /// What to say beside it
    note: Option<check::Note>,
    /// Where the explanation is
    explain: check::Explain,
    on_confirm: EventHandler,
) -> Element {
    let skin = super::style::use_skin();
    let words = match busy {
        None => check::CONFIRM,
        Some(check::Busy::Asking) => check::ASKING,
        Some(check::Busy::Confirming) => check::CONFIRMING,
    };
    let (alert, quiet) = match note {
        Some(check::Note { words, alarm: true }) => (Some(words), None),
        Some(check::Note {
            words,
            alarm: false,
        }) => (None, Some(words)),
        None => (None, None),
    };
    rsx! {
        div { class: "ui-actions ui-window-check",
            if let Some(words) = alert {
                p { class: "ui-compose-alert", role: "alert", "{words}" }
            }
            // A live region is announced when its text changes, not when it
            // is inserted with its text: this one is always there
            p {
                class: "post-meta ui-window-note",
                role: "status",
                if let Some(words) = quiet {
                    "{words}"
                }
            }
            button {
                class: skin.primary(),
                r#type: "button",
                disabled: busy.is_some(),
                aria_busy: busy.is_some().then_some("true"),
                onclick: move |_| on_confirm.call(()),
                "{words}"
            }
            match explain {
                check::Explain::Beside => rsx! {
                    p { class: "post-meta ui-window-why", "{check::WHY_AGAIN}" }
                },
                check::Explain::BehindWhy => rsx! {
                    details { class: "post-meta ui-window-why",
                        summary { "{check::WHY}" }
                        p { "{check::WHY_AGAIN}" }
                    }
                },
            }
        }
    }
}

/// What stops a signed-in operator posting: a suspension, or no poster yet.
/// Nothing when they can post: who is signed in is in the header's menu
/// ([`MenuLines`])
fn cannot_post_line(signed_in: &SignedIn) -> Element {
    let operator = &signed_in.operator().display_name;
    let why = match (signed_in.suspension(), signed_in.poster()) {
        (Some(ban), _) => rsx! {
            "Signed in as {operator}. {ban.human_summary()}. "
            a { href: "{ban.appeal_url}", "How to appeal" }
        },
        (None, None) => rsx! {
            "Signed in as {operator}. You have no operator poster yet, so you can't post here."
        },
        (None, Some(_)) => return rsx! {},
    };
    rsx! {
        p { class: "post-meta", role: "status", {why} }
    }
}

/// What the header's menu says of who is signed in. The header is the
/// server's markup, outside the island, so a client writes these there as
/// text: none of it is markup
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuLines {
    /// The operator's display name; its first letter stands for the account
    pub operator: String,
    /// The operator poster's name and its page, when there is one
    pub poster: Option<(String, String)>,
    /// [`window_line`]
    pub window: String,
}

impl MenuLines {
    /// The menu's lines while signed in and inside the check window; `None`
    /// in every other state, which [`SessionStatusView`] explains
    pub fn of(session: &Session) -> Option<Self> {
        let Session::SignedIn(signed_in) = session else {
            return None;
        };
        Some(Self {
            operator: signed_in.operator().display_name.to_string(),
            poster: signed_in.poster().map(|poster| {
                let page = AgoraLink::Profile(GetProfileInput {
                    name: poster.name.clone(),
                })
                .site_path();
                (poster.name.to_string(), page)
            }),
            window: window_line(signed_in.window()),
        })
    }
}

#[cfg(all(test, feature = "dioxus-ssr"))]
mod tests;
