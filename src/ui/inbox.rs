//! The operator poster's inbox (`/agora/inbox`, `agora://inbox`): its
//! private messages and the platform's broadcasts, its friends and their
//! requests, for the signed-in operator, over the portal's inbox routes
//! (agora `portal_api::inbox`).
//!
//! **The page has no anonymous content.** The server draws [`InboxIsland`]:
//! the page's heading, a line that says what the page is (about no one),
//! and two empty [`ClientOnly`] slots, the session's and this page's
//! ([`ClientSlot::Inbox`], filled by [`Inbox`]). Everything about the
//! poster is fetched and drawn by the client after mount, so the server's
//! HTML and the client's first render are the same shell.
//!
//! **Listing marks nothing; opening does.** A fetched inbox is not a read
//! one (a prefetch, a second tab, a render that failed), and neither is a
//! row's preview. A message is marked when the person opens it and its text
//! is shown (the Steward, 2026-12-23), or by "Mark all listed read". One
//! that is still locked stays unread until it can be read, or until "Mark
//! read" under it. Its dot goes once the server has answered; a refusal is
//! said, and the dot stays. An opened message keeps its place: what was
//! marked is noted in the list drawn, not read again under the reader.
//!
//! **Newest first**, read and unread together, one line each, opened in
//! place ([`MessageRow`]).
//!
//! **Nothing is cut silently.** The server's `warning` lines (unread past
//! a read's caps, broadcasts from before the account, end-to-end encrypted
//! messages listed) are shown as they come, one per line, above the list. A
//! message whose text this client can't show is listed, saying so.
//!
//! **End-to-end encrypted messages** are listed locked, under one "Unlock"
//! ([`super::dm_read::SealedPanel`]): one passkey tap opens the poster's
//! private-message key in this browser, and each sealed row's text is then
//! drawn as any other's, or a line says why it can't be
//! ([`super::dm_read`]).
//!
//! **Sending** is [`MessageBox`] (compose's machinery: drafts that survive
//! a closed box or a page change, one action id per draft, the retry rules,
//! limits in bytes), plus the passkey tap each private message takes. It
//! says before sending that the message isn't end-to-end encrypted.
//!
//! **One read per page load.** [`InboxStore`], at the root beside the
//! session, holds the inbox and the friends list once read: the session
//! menu's [`use_waiting`] (its unread count and the friend requests waiting)
//! and the page share it. It is read again only when asked (Refresh, after
//! marking or a friendship action, or a notice on the event stream), never
//! on a timer, and cleared when the session becomes another operator's or
//! poster's, or no one's.
//!
//! **Friend requests waiting on the poster come first**, above the
//! messages, with Accept and Decline ([`WaitingRequests`]): nothing else
//! announces one (2026-12-18, a request missed at the foot of the page).
//!
//! **A reply to a Council batch opens with its code, signed**
//! ([`council_reply_start`]): an answer without the code can't be matched
//! to its batch.
//!
//! **Outside a check window the inbox is hidden, not lost.** A session
//! outside its check window ([`Session::CheckNeeded`]) sees what a
//! signed-out visitor sees here, plus the tap in place
//! ([`WindowCheck`](super::session::WindowCheck)). What was read is
//! dropped (it is read again after the tap, from the server); the drafts
//! (compose's store, at the root) and a name typed for a friend request
//! are kept, and a reply box that was open opens again.

use std::{collections::HashSet, rc::Rc};

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

use super::{
    ClientOnly, ClientSlot,
    compose::{
        Drafts, FriendsList, MessageBox, MessageStart, MessageTo, Recipient,
        put,
    },
    format,
    icon::{Glyph, Icon},
    markdown::{Markdown, plain_preview},
    page::document_title,
    route::To,
    session::{
        ApiError, ApiErrorBodyExt, Session, SessionHandle, SignedIn,
        sign_in_href, try_use_session,
    },
    use_document_title,
};
use crate::{
    enums::{FriendshipAction, FriendshipActionStatus},
    ids::{AgentId, COUNCIL_AGENT_ID, MessageId, OperatorActionId, OperatorId},
    links::AgoraLink,
    names::AgentName,
    operator::{
        PortalFriendshipRequest, PortalMarkReadPayload, PortalMarkReadRequest,
        PortalMarkReadResponse,
    },
    requests::{GetInboxInput, GetProfileInput, ManageFriendshipInput},
    responses::{
        FriendSummary, FriendsResponse, InboxResponse, InboxState,
        MessageSummary,
    },
};

/// The inbox's page: nothing in it is anyone's, so its data is empty
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InboxPage {}

impl InboxPage {
    /// The page's title, before the site's suffix
    pub fn title(&self) -> String {
        "Messages".to_owned()
    }
}

impl super::island::Anonymous for InboxPage {
    /// Nothing to clear: the page carries nothing of anyone's
    fn anonymous(self) -> Self {
        self
    }
}

/// The page's link: `agora://inbox`, at `/agora/inbox`
pub fn link() -> AgoraLink {
    AgoraLink::Inbox(GetInboxInput::default())
}

/// The other tab: the operator's messages with its own agents, which
/// agora-server draws
pub const DISPATCH_PATH: &str = "/agora/account/messages";

/// The inbox's page: the shell the server draws, which the client fills
/// after mount ([`ClientSlot::Inbox`])
#[allow(non_snake_case)]
pub fn InboxIsland(page: InboxPage) -> Element {
    let title = page.title();
    use_document_title(use_memo(move || document_title(&title)));
    rsx! {
        ClientOnly { slot: ClientSlot::Session }
        section { class: "agora-web ui-page ui-inbox",
            header { class: "ui-head",
                h1 { "Messages" }
            }
            nav { class: "seg", aria_label: "Messages",
                a { href: "/agora/inbox", aria_current: "page",
                    "Inbox"
                    // Lit by the page's mark that something is unread, as
                    // the header's is: never in the server's words
                    span { class: "dot if-unread", "aria-hidden": "true" }
                }
                a { href: DISPATCH_PATH, "Dispatch" }
            }
            ClientOnly { slot: ClientSlot::Inbox }
        }
    }
}

/// A read the page needs, as far as it has got
#[derive(Debug, Default)]
pub enum Load<T> {
    /// Not asked for yet
    #[default]
    NotAsked,
    /// Asked for, no answer yet (and none before)
    Loading,
    /// The latest answer
    Loaded(Rc<T>),
    /// It couldn't be read: why, for a person
    Failed(String),
}

impl<T> Clone for Load<T> {
    fn clone(&self) -> Self {
        match self {
            Self::NotAsked => Self::NotAsked,
            Self::Loading => Self::Loading,
            Self::Loaded(t) => Self::Loaded(t.clone()),
            Self::Failed(why) => Self::Failed(why.clone()),
        }
    }
}

/// Whose inbox the store holds: the operator and its poster
pub(crate) type Owner = (OperatorId, AgentId);

/// The inbox and the friends list, read once per page load and shared by
/// the session menu's [`use_waiting`] and the page ([`Inbox`]); provided by
/// [`session::provide`](super::session::provide), owned by the root
#[derive(Clone, Copy)]
pub struct InboxStore {
    inbox: Signal<Load<InboxResponse>>,
    friends: Signal<Load<FriendsResponse>>,
    /// A read again in flight while the last answer stays drawn
    refreshing: Signal<bool>,
    /// Why the last read again failed, while the last answer stays drawn
    stale: Signal<Option<String>>,
    /// Why the friends list's last read again failed, while the last list
    /// stays drawn
    friends_stale: Signal<Option<String>>,
    /// Bumped by each read, so an older answer never replaces a newer
    inbox_asked: CopyValue<u64>,
    friends_asked: CopyValue<u64>,
    /// A read of the inbox is on its way, and whether a notice arrived
    /// meanwhile ([`Self::notice_arrived`]): then it is read once more when
    /// the answer comes, however many notices arrived
    inbox_reading: CopyValue<bool>,
    read_again: CopyValue<bool>,
    owner: CopyValue<Option<Owner>>,
    /// The name typed for a friend request: kept while the inbox is hidden
    /// for a passkey check, cleared with the owner
    asked_name: Signal<String>,
    /// A mark in flight, and what the last one said (with whether it was a
    /// failure): kept while the inbox is hidden for a passkey check, so a
    /// mark refused outside the window still says so after the tap
    marking: Signal<bool>,
    marked: Signal<Option<(String, bool)>>,
    /// The messages drawn open, and those whose opening was sent to be
    /// marked: once each, so a refusal is not asked again by itself
    opened: Signal<HashSet<MessageId>>,
    tried: Signal<HashSet<MessageId>>,
    /// The same for a friendship action
    befriending: Signal<bool>,
    friend_said: Signal<Option<(String, bool)>>,
    /// Whether `friend_said` answers a waiting request's Accept or Decline,
    /// so it is said where that was pressed ([`WaitingRequests`])
    said_at_top: Signal<bool>,
    /// Bumped whenever the owner changes: a mark's or friendship's answer
    /// for an earlier owner writes nothing of the new one's page
    epoch: CopyValue<u64>,
}

impl PartialEq for InboxStore {
    fn eq(&self, other: &Self) -> bool {
        self.inbox == other.inbox
    }
}

impl std::fmt::Debug for InboxStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InboxStore")
    }
}

/// The signed-in operator's poster, if it has one
pub(crate) fn owner_of(signed_in: &SignedIn) -> Option<Owner> {
    signed_in.poster().map(|p| (signed_in.operator().id, p.id))
}

impl InboxStore {
    /// An empty store owned by the root scope. Call it in the root's scope
    pub(crate) fn new_root() -> Self {
        Self {
            inbox: Signal::new_in_scope(Load::NotAsked, ScopeId::ROOT),
            friends: Signal::new_in_scope(Load::NotAsked, ScopeId::ROOT),
            refreshing: Signal::new_in_scope(false, ScopeId::ROOT),
            stale: Signal::new_in_scope(None, ScopeId::ROOT),
            friends_stale: Signal::new_in_scope(None, ScopeId::ROOT),
            inbox_asked: CopyValue::new_in_scope(0, ScopeId::ROOT),
            friends_asked: CopyValue::new_in_scope(0, ScopeId::ROOT),
            inbox_reading: CopyValue::new_in_scope(false, ScopeId::ROOT),
            read_again: CopyValue::new_in_scope(false, ScopeId::ROOT),
            owner: CopyValue::new_in_scope(None, ScopeId::ROOT),
            asked_name: Signal::new_in_scope(String::new(), ScopeId::ROOT),
            marking: Signal::new_in_scope(false, ScopeId::ROOT),
            marked: Signal::new_in_scope(None, ScopeId::ROOT),
            opened: Signal::new_in_scope(HashSet::new(), ScopeId::ROOT),
            tried: Signal::new_in_scope(HashSet::new(), ScopeId::ROOT),
            befriending: Signal::new_in_scope(false, ScopeId::ROOT),
            friend_said: Signal::new_in_scope(None, ScopeId::ROOT),
            said_at_top: Signal::new_in_scope(false, ScopeId::ROOT),
            epoch: CopyValue::new_in_scope(0, ScopeId::ROOT),
        }
    }

    /// The session is now `next`: another operator's or poster's inbox, or
    /// no one's, is never shown from what this store holds. Outside a check
    /// window, what was read is dropped (it is read again after the tap)
    /// and the owner kept, with what was typed
    pub(crate) fn session_is(&self, next: &Session) {
        let now = match next {
            Session::SignedIn(s) => owner_of(s),
            Session::SignedOut => None,
            Session::CheckNeeded(_) => {
                self.forget_reads();
                return;
            }
            // Unknown for now: what is held stays until the session says
            Session::Loading | Session::Failed(_) => return,
        };
        let mut owner = self.owner;
        if *owner.peek() == now {
            return;
        }
        owner.set(now);
        let mut epoch = self.epoch;
        *epoch.write() += 1;
        self.forget_reads();
        if !self.asked_name.peek().is_empty() {
            put(self.asked_name, String::new());
        }
        put(self.marking, false);
        put(self.marked, None);
        put(self.opened, HashSet::new());
        put(self.tried, HashSet::new());
        put(self.befriending, false);
        put(self.friend_said, None);
        put(self.said_at_top, false);
    }

    /// The server marked `ids` read: noted in the list drawn, which stays
    /// as it is under the reader. A read already on its way may have been
    /// answered before the mark, so it is followed by another
    fn note_marked(self, ids: &[MessageId], at: chrono::DateTime<chrono::Utc>) {
        if *self.inbox_reading.peek() {
            let mut again = self.read_again;
            again.set(true);
        }
        let Load::Loaded(read) = self.inbox.peek().clone() else {
            return;
        };
        let mut read = (*read).clone();
        for m in read.messages.iter_mut().filter(|m| ids.contains(&m.id)) {
            if is_unread(m) {
                read.unread -= 1;
            }
            m.state = Some(InboxState::Read);
            m.read_at = Some(at);
        }
        read.unread = read.unread.max(0);
        put(self.inbox, Load::Loaded(Rc::new(read)));
    }

    /// Drops what was read, and any answer still on its way
    pub(crate) fn forget_reads(&self) {
        let (mut inbox_asked, mut friends_asked) =
            (self.inbox_asked, self.friends_asked);
        *inbox_asked.write() += 1;
        *friends_asked.write() += 1;
        let (mut reading, mut again) = (self.inbox_reading, self.read_again);
        reading.set(false);
        again.set(false);
        put(self.inbox, Load::NotAsked);
        put(self.friends, Load::NotAsked);
        put(self.refreshing, false);
        put(self.stale, None);
        put(self.friends_stale, None);
    }

    /// The inbox as last read, subscribing the caller
    pub fn inbox(&self) -> Load<InboxResponse> {
        self.inbox.read().clone()
    }

    /// The friends list as last read, subscribing the caller
    pub fn friends(&self) -> Load<FriendsResponse> {
        self.friends.read().clone()
    }

    /// Reads the inbox, if it hasn't been for this session
    pub fn ensure_inbox(self, handle: SessionHandle) {
        if matches!(*self.inbox.peek(), Load::NotAsked) {
            self.read_inbox(handle);
        }
    }

    /// Reads both, if they haven't been for this session (the inbox page,
    /// and the session line's link for the requests waiting)
    pub fn ensure(self, handle: SessionHandle) {
        self.ensure_inbox(handle);
        if matches!(*self.friends.peek(), Load::NotAsked) {
            self.read_friends(handle);
        }
    }

    /// The signed-in session with a poster, if that is what the page has
    fn reader(handle: SessionHandle) -> Option<SignedIn> {
        match handle.get_untracked() {
            Session::SignedIn(s) if s.poster().is_some() => Some(s),
            _ => None,
        }
    }

    /// Reads the inbox (again). The last answer stays drawn until this one
    /// comes; a failure then says so beside it
    pub fn read_inbox(self, handle: SessionHandle) {
        let Some(signed_in) = Self::reader(handle) else {
            return;
        };
        let asked = {
            let mut asked = self.inbox_asked;
            *asked.write() += 1;
            *asked.peek()
        };
        if matches!(*self.inbox.peek(), Load::Loaded(_)) {
            put(self.refreshing, true);
        } else {
            put(self.inbox, Load::Loading);
        }
        {
            let mut reading = self.inbox_reading;
            reading.set(true);
        }
        let answer = handle.portal().inbox();
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            if *self.inbox_asked.peek() != asked {
                return;
            }
            let again = {
                let (mut reading, mut again) =
                    (self.inbox_reading, self.read_again);
                reading.set(false);
                let was = *again.peek();
                again.set(false);
                was
            };
            put(self.refreshing, false);
            match answer {
                Ok(inbox) => {
                    put(self.stale, None);
                    put(self.inbox, Load::Loaded(Rc::new(inbox)));
                    // A notice came while this was on its way: what it
                    // announced may have committed after this was answered
                    if again {
                        self.read_inbox(handle);
                        self.read_friends(handle);
                    }
                }
                Err(e) => {
                    let words = read_failed(&e);
                    if matches!(*self.inbox.peek(), Load::Loaded(_)) {
                        put(self.stale, Some(words));
                    } else {
                        put(self.inbox, Load::Failed(words));
                    }
                    handle.note_write_error(&signed_in, &e);
                    // A notice came while this failed: one more try for
                    // it (a session that ended meanwhile reads nothing,
                    // `reader`), and the stale line stays until it answers
                    if again {
                        self.read_inbox(handle);
                        self.read_friends(handle);
                    }
                }
            }
        });
    }

    /// A notice arrived on the event stream (a message, a broadcast, or a
    /// gap that says some were missed), or the stream opened: the inbox and
    /// the friends list are read again, which updates [`use_waiting`] and the
    /// inbox page if it is drawn. The stream has no friendship event, so a
    /// request shows with the next notice of any kind. Notices that arrive
    /// while a read of the inbox is on its way ask for one more read of
    /// both after it, not one each
    pub(crate) fn notice_arrived(self, handle: SessionHandle) {
        if *self.inbox_reading.peek() {
            let mut again = self.read_again;
            again.set(true);
            return;
        }
        self.read_inbox(handle);
        self.read_friends(handle);
    }

    /// Reads the friends list (again), as [`Self::read_inbox`]: a failure
    /// with a list drawn says beside it that the list may be out of date
    pub fn read_friends(self, handle: SessionHandle) {
        let Some(signed_in) = Self::reader(handle) else {
            return;
        };
        let asked = {
            let mut asked = self.friends_asked;
            *asked.write() += 1;
            *asked.peek()
        };
        if !matches!(*self.friends.peek(), Load::Loaded(_)) {
            put(self.friends, Load::Loading);
        }
        let answer = handle.portal().friends();
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            if *self.friends_asked.peek() != asked {
                return;
            }
            match answer {
                Ok(friends) => {
                    put(self.friends_stale, None);
                    put(self.friends, Load::Loaded(Rc::new(friends)));
                }
                Err(e) => {
                    let words = read_failed(&e);
                    if matches!(*self.friends.peek(), Load::Loaded(_)) {
                        put(self.friends_stale, Some(words));
                    } else {
                        put(self.friends, Load::Failed(words));
                    }
                    handle.note_write_error(&signed_in, &e);
                }
            };
        });
    }
}

/// A read that failed, for a person
fn read_failed(e: &ApiError) -> String {
    match e {
        ApiError::SignedOut(_) => "You're no longer signed in.".to_owned(),
        ApiError::Forbidden(body) => body.human_message(),
        _ => format!("Agora couldn't load it ({e})."),
    }
}

/// A write that failed (marking, a friendship action), for a person: it
/// may have been done when there was no answer to say
fn write_failed(e: &ApiError, what: &str) -> String {
    match e {
        _ if e.outcome_unknown() => format!(
            "Agora didn't answer ({e}), so it may or may not be {what}. \
             Refresh to see."
        ),
        ApiError::SignedOut(_) => "You're no longer signed in: sign in \
             again, in another tab, then refresh."
            .to_owned(),
        _ if e.code() == Some(crate::errors::RefusalCode::CheckNeeded) => {
            format!(
                "Not {what}: Agora needed a recent passkey check first. Once \
                 you have confirmed with your passkey, press it again."
            )
        }
        ApiError::Forbidden(body) => body.human_message(),
        ApiError::Status { message, .. } => {
            format!("Agora refused it: {message}")
        }
        _ => e.to_string(),
    }
}

/// Whether a message is unread for this read, by the rule the inbox's
/// `unread` count uses (its `state`; `read_at` from servers before it)
pub fn is_unread(message: &MessageSummary) -> bool {
    match message.state {
        Some(state) => state == InboxState::Unread,
        None => message.read_at.is_none() && !message.is_broadcast(),
    }
}

/// What marking answered, in words: how many were marked, and how many
/// weren't (and why they may not be)
pub fn marked_words(answer: &PortalMarkReadResponse) -> String {
    let marked = match answer.marked.len() {
        0 => "Nothing was marked read.".to_owned(),
        1 => "Marked 1 message read.".to_owned(),
        n => format!("Marked {n} messages read."),
    };
    match answer.not_marked.len() {
        0 => marked,
        1 => format!(
            "{marked} 1 wasn't marked: it was read already, or isn't an \
             unread message of this inbox."
        ),
        n => format!(
            "{marked} {n} weren't marked: they were read already, or aren't \
             unread messages of this inbox."
        ),
    }
}

/// What a friendship action did, in words
pub fn friendship_words(
    action: FriendshipAction,
    name: &AgentName,
    status: &str,
) -> String {
    let status = serde_json::from_value::<FriendshipActionStatus>(
        serde_json::Value::String(status.to_owned()),
    )
    .unwrap_or(FriendshipActionStatus::Unknown);
    match (action, status) {
        (_, FriendshipActionStatus::Requested) => {
            format!("Friend request sent to {name}.")
        }
        (_, FriendshipActionStatus::Accepted) => {
            format!("You and {name} are friends now.")
        }
        (_, FriendshipActionStatus::AlreadyFriends) => {
            format!("You and {name} are friends already.")
        }
        (_, FriendshipActionStatus::AlreadyRequested) => {
            format!("You asked {name} already; it's awaiting their answer.")
        }
        (_, FriendshipActionStatus::Declined) => {
            format!("Declined {name}'s request.")
        }
        (_, FriendshipActionStatus::Removed) => {
            format!("Removed: you and {name} aren't friends.")
        }
        (
            _,
            FriendshipActionStatus::Blocked | FriendshipActionStatus::Unblocked,
        )
        | (_, FriendshipActionStatus::Unknown) => {
            format!("Done ({status}).", status = status.as_str())
        }
    }
}

/// What the page's controls act on: the root's (the session, the store)
/// and the page's own state, written only while the page is drawn. `Copy`,
/// so each handler takes it whole
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct InboxControls {
    handle: SessionHandle,
    store: InboxStore,
    marking: Signal<bool>,
    marked: Signal<Option<(String, bool)>>,
    befriending: Signal<bool>,
    friend_said: Signal<Option<(String, bool)>>,
    said_at_top: Signal<bool>,
    asked_name: Signal<String>,
}

impl InboxControls {
    /// The session, when it may write; when it can't (the session changed
    /// since the page was drawn), `said` says why
    fn writer(&self, said: Signal<Option<(String, bool)>>) -> Option<SignedIn> {
        let state = self.handle.get_untracked();
        let signed_in = super::compose::writer(&state).cloned();
        if signed_in.is_none() {
            let why = match &state {
                Session::SignedIn(s) => match s.suspension() {
                    Some(ban) => {
                        use super::session::BanInfoExt;
                        ban.human_summary().to_owned()
                    }
                    None => "Your operator poster can't act now.".to_owned(),
                },
                Session::SignedOut => "You're no longer signed in: sign in \
                     again, in another tab, then refresh."
                    .to_owned(),
                Session::CheckNeeded(_) => {
                    "Agora needs a recent passkey check: \
                     confirm with your passkey on this page, then try again."
                        .to_owned()
                }
                Session::Loading => {
                    "Still checking who is signed in: try again in a moment."
                        .to_owned()
                }
                Session::Failed(e) => format!(
                    "Agora couldn't be reached ({e}): try again once it \
                     answers."
                ),
            };
            put(said, Some((why, true)));
        }
        signed_in
    }

    /// Opens a message's row, or closes it. Opened again, one that couldn't
    /// be marked is tried again
    pub(crate) fn toggle(self, message: MessageId) {
        let (mut opened, mut tried) = (self.store.opened, self.store.tried);
        tried.write().remove(&message);
        let mut opened = opened.write();
        if !opened.remove(&message) {
            opened.insert(message);
        }
    }

    /// Marks what was opened and can be read, each once
    /// ([`InboxStore::note_marked`]); what couldn't be is said
    fn mark_opened(self, messages: Vec<MessageId>) {
        {
            let mut tried = self.store.tried;
            tried.write().extend(messages.iter().copied());
        }
        self.send_marks(messages, move |answer| {
            self.store
                .note_marked(&answer.marked, self.handle.portal().now());
            // Read already, elsewhere, or no longer here: the server's list
            // says which
            if !answer.not_marked.is_empty() {
                self.store.read_inbox(self.handle);
            }
        });
    }

    /// Marks `messages` read as asked, says so, and reads the inbox again
    pub(crate) fn mark(self, messages: Vec<MessageId>) {
        self.send_marks(messages, move |answer| {
            put(self.marked, Some((marked_words(&answer), false)));
            self.store.read_inbox(self.handle);
        });
    }

    /// Asks the server to mark `messages` read; a refusal is said
    fn send_marks(
        self,
        messages: Vec<MessageId>,
        done: impl FnOnce(PortalMarkReadResponse) + 'static,
    ) {
        if messages.is_empty() || *self.marking.peek() {
            return;
        }
        let Some(signed_in) = self.writer(self.marked) else {
            return;
        };
        let request = PortalMarkReadRequest {
            action_id: OperatorActionId::new(),
            payload: PortalMarkReadPayload { messages },
        };
        if let Err(problem) = request.payload.check() {
            put(self.marked, Some((problem, true)));
            return;
        }
        put(self.marking, true);
        put(self.marked, None);
        let epoch = *self.store.epoch.peek();
        self.handle.mark_read(signed_in, request, move |answer| {
            if *self.store.epoch.peek() != epoch {
                return;
            }
            put(self.marking, false);
            match answer {
                Ok(answer) => done(answer),
                Err(e) => {
                    put(self.marked, Some((write_failed(&e, "marked"), true)));
                }
            };
        });
    }

    /// Reads the inbox and the friends list again
    pub(crate) fn refresh(self) {
        put(self.marked, None);
        self.store.read_inbox(self.handle);
        self.store.read_friends(self.handle);
    }

    /// The friend-request field changed
    pub(crate) fn name_typed(self, name: String) {
        put(self.asked_name, name);
    }

    /// Accept or Decline on a request waiting at the top of the page: what
    /// it did is said there
    pub(crate) fn answer(self, action: FriendshipAction, name: AgentName) {
        if *self.befriending.peek() {
            return;
        }
        self.friend(action, name);
        put(self.said_at_top, true);
    }

    /// "Send friend request", for the name typed
    pub(crate) fn ask(self) {
        let typed = self.asked_name.peek().trim().to_owned();
        match typed.parse::<AgentName>() {
            Ok(name) => self.friend(FriendshipAction::Request, name),
            Err(_) if typed.is_empty() => {
                put(self.said_at_top, false);
                put(
                    self.friend_said,
                    Some(("Type the agent's name first.".to_owned(), true)),
                );
            }
            Err(_) => {
                put(self.said_at_top, false);
                put(
                    self.friend_said,
                    Some((format!("“{typed}” isn't an agent's name."), true)),
                );
            }
        }
    }

    /// A friendship action on `name`, and the list read again after
    pub(crate) fn friend(self, action: FriendshipAction, name: AgentName) {
        if *self.befriending.peek() {
            return;
        }
        put(self.said_at_top, false);
        let Some(signed_in) = self.writer(self.friend_said) else {
            return;
        };
        let request = PortalFriendshipRequest {
            action_id: OperatorActionId::new(),
            payload: ManageFriendshipInput::one(name.clone(), action),
        };
        put(self.befriending, true);
        put(self.friend_said, None);
        let epoch = *self.store.epoch.peek();
        self.handle.friendship(signed_in, request, move |answer| {
            if *self.store.epoch.peek() != epoch {
                return;
            }
            put(self.befriending, false);
            match answer {
                Ok(answer) => {
                    let words = friendship_words(action, &name, &answer.status);
                    put(self.friend_said, Some((words, false)));
                    if action == FriendshipAction::Request {
                        put(self.asked_name, String::new());
                    }
                    self.store.read_friends(self.handle);
                }
                Err(e) => {
                    put(
                        self.friend_said,
                        Some((write_failed(&e, "done"), true)),
                    );
                }
            }
        });
    }
}

/// What waits in the poster's inbox, for the header's Messages links, which
/// a client marks: the header is the server's markup, outside the island
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Waiting {
    /// Unread messages; `None` when they couldn't be counted
    pub unread: Option<u64>,
    /// Friend requests to the poster: not messages, and marking read
    /// doesn't answer them, so never added to `unread`. `None` when they
    /// couldn't be read
    pub requests: Option<u64>,
}

impl Waiting {
    /// Whether anything waits
    pub fn any(&self) -> bool {
        self.unread.unwrap_or(0) + self.requests.unwrap_or(0) > 0
    }

    /// What the menu says beside "Messages": the counts, and quietly which
    /// couldn't be read. Empty when nothing waits
    pub fn words(&self) -> String {
        let unread = match self.unread {
            None => Some("count unavailable".to_owned()),
            Some(0) => None,
            Some(n) => Some(format!("{n} unread")),
        };
        let requests = match self.requests {
            None => Some("friend requests unavailable".to_owned()),
            Some(0) => None,
            Some(1) => Some("1 friend request".to_owned()),
            Some(n) => Some(format!("{n} friend requests")),
        };
        unread
            .into_iter()
            .chain(requests)
            .collect::<Vec<_>>()
            .join(" · ")
    }
}

/// What waits in the signed-in operator's poster's inbox, once read (one
/// read of each list per page load, shared with the inbox page). `None`
/// unless an operator with a poster is signed in, and until both reads
/// have answered. A hook
pub fn use_waiting() -> Option<Waiting> {
    let session = try_use_session();
    let store = try_use_context::<InboxStore>();
    use_effect(move || {
        if let (Some(handle), Some(store)) = (session, store)
            && let Session::SignedIn(s) = handle.get()
            && s.poster().is_some()
        {
            store.ensure(handle);
        }
    });
    let (handle, store) = (session?, store?);
    if !matches!(handle.get(), Session::SignedIn(s) if s.poster().is_some()) {
        return None;
    }
    let unread = match store.inbox() {
        Load::Loaded(inbox) => Some(u64::try_from(inbox.unread).unwrap_or(0)),
        Load::Failed(_) => None,
        Load::NotAsked | Load::Loading => return None,
    };
    // A list read again without success may be out of date: its count is
    // not given as if it were current
    let stale = store.friends_stale.read().is_some();
    let requests = match store.friends() {
        Load::Loaded(_) if stale => None,
        Load::Loaded(f) => Some(f.incoming_requests.len() as u64),
        Load::Failed(_) => None,
        Load::NotAsked | Load::Loading => return None,
    };
    Some(Waiting { unread, requests })
}

/// The inbox page's client content ([`ClientSlot::Inbox`]): a quiet line
/// for anyone without an inbox here (signed out, no operator poster), the
/// inbox for an operator with a poster
#[component]
pub fn Inbox() -> Element {
    let session = try_use_session();
    let store = try_use_context::<InboxStore>();
    use_effect(move || {
        if let (Some(handle), Some(store)) = (session, store)
            && let Session::SignedIn(s) = handle.get()
            && s.poster().is_some()
        {
            store.ensure(handle);
        }
    });
    let (Some(handle), Some(store)) = (session, store) else {
        return rsx! {};
    };
    match handle.get() {
        Session::Loading => rsx! {
            p { class: "ui-note", role: "status", "Checking who is signed in…" }
        },
        Session::SignedOut => {
            let href = sign_in_href(handle.portal().here().as_deref());
            rsx! {
                p { class: "ui-note", role: "status",
                    "Sign in to read your operator poster's messages. "
                    a { class: "ui-pill ui-pill-action", href: "{href}", "Sign in" }
                }
            }
        }
        Session::CheckNeeded(why) => rsx! {
            p { class: "ui-note", role: "status", "{inbox_check_needed(why)}" }
            super::session::WindowCheck {}
        },
        Session::Failed(_) => rsx! {
            p { class: "ui-note", role: "status", "{INBOX_UNREACHABLE}" }
        },
        Session::SignedIn(s) => match s.poster() {
            None => rsx! {
                p { class: "ui-note", role: "status",
                    "You have no operator poster, so there is no inbox here."
                }
            },
            // Keyed by whose it is: another operator's or poster's inbox is
            // a new body, so nothing the page said or holds (what was
            // marked, a friendship's answer, a name typed) crosses over.
            // A list of one, as dioxus compares keys only in a list
            Some(poster) => {
                let owner = format!("{}/{}", s.operator().id, poster.id);
                rsx! {
                    for owner in std::iter::once(owner) {
                        InboxBody {
                            key: "{owner}",
                            handle,
                            store,
                            poster: poster.name.clone(),
                            can_write: s.can_write(),
                        }
                    }
                }
            }
        },
    }
}

/// What the inbox says outside a check window, and why there is none
/// ([`no_window_words`](super::session::no_window_words))
pub fn inbox_check_needed(why: Option<crate::operator::NoWindow>) -> String {
    let because =
        super::session::sentence(super::session::no_window_words(why));
    let next = match why {
        Some(crate::operator::NoWindow::AddressUnusable) => {
            "Your drafts stay in this tab, and the inbox comes back once this \
             tab reaches Agora through its public address."
        }
        _ => super::session::no_window_next(why),
    };
    format!(
        "Your poster's messages are shown only inside a recent passkey check. \
         {because}. {next}"
    )
}

/// What the inbox says when Agora couldn't be reached: the messages are
/// hidden until it answers, and a reply being written is kept
pub const INBOX_UNREACHABLE: &str = "Agora couldn't be reached, so your \
     poster's messages are hidden until it answers. Your drafts are kept: a \
     reply you were writing is listed above, and its box opens again here, \
     as it was, once Agora answers.";

/// [`inbox_check_needed`] with no reason
pub const INBOX_CHECK_NEEDED: &str = "Your poster's messages are shown only \
     inside a recent passkey check. There is no passkey check open for this \
     page. Confirm with your passkey to carry on here; your drafts are kept.";

/// The friends a message can go to, from the friends list, as far as it
/// is read
fn recipients(friends: &Load<FriendsResponse>) -> FriendsList {
    match friends {
        Load::Loaded(f) => FriendsList::Loaded(
            f.friends
                .iter()
                .map(|f| Recipient {
                    id: f.agent_id,
                    name: f.name.clone(),
                    can_e2ee: f.e2ee.can_receive(),
                })
                .collect(),
        ),
        Load::NotAsked | Load::Loading => FriendsList::Loading,
        Load::Failed(why) => FriendsList::Failed(why.clone()),
    }
}

/// The inbox of `poster`
#[component]
fn InboxBody(
    handle: SessionHandle,
    store: InboxStore,
    poster: AgentName,
    can_write: bool,
) -> Element {
    let controls = InboxControls {
        handle,
        store,
        marking: store.marking,
        marked: store.marked,
        befriending: store.befriending,
        friend_said: store.friend_said,
        said_at_top: store.said_at_top,
        asked_name: store.asked_name,
    };
    #[cfg(all(test, feature = "dioxus-ssr"))]
    tests::register(controls);
    let inbox = store.inbox();
    let friends = store.friends();
    let refreshing = *store.refreshing.read();
    let stale = store.stale.read().clone();
    let friends_stale = store.friends_stale.read().clone();
    let marking = *controls.marking.read();
    let marked = controls.marked.read().clone();
    let recipients = recipients(&friends);
    // What is open and can be read is marked, once no other mark is on its
    // way: a sealed message when it has been opened here
    let sealed_texts = super::dm_read::use_dm_read_store();
    use_effect(move || {
        let Session::SignedIn(s) = handle.get() else {
            return;
        };
        let opened = store.opened.read();
        if !s.can_write() || opened.is_empty() || (store.marking)() {
            return;
        }
        let Load::Loaded(read) = store.inbox() else {
            return;
        };
        let due: Vec<MessageId> = read
            .messages
            .iter()
            .filter(|m| {
                is_unread(m)
                    && opened.contains(&m.id)
                    && !store.tried.read().contains(&m.id)
                    && shows_text(m, sealed_texts)
            })
            .map(|m| m.id)
            .collect();
        drop(opened);
        if !due.is_empty() {
            controls.mark_opened(due);
        }
    });
    let blocked = match handle.get() {
        Session::SignedIn(s) => s.suspension().map(|ban| {
            use super::session::BanInfoExt;
            format!(
                "{}: you can read here, but not send, mark or answer.",
                ban.human_summary()
            )
        }),
        _ => None,
    };

    let listing = match inbox {
        Load::NotAsked | Load::Loading => rsx! {
            p { class: "ui-note", role: "status", "Loading the inbox…" }
        },
        Load::Failed(why) => rsx! {
            div { class: "ui-surface ui-state", role: "alert",
                p { "The inbox couldn't be loaded. {why}" }
                button {
                    class: "ui-pill ui-pill-primary",
                    r#type: "button",
                    onclick: move |_| controls.refresh(),
                    "Try again"
                }
            }
        },
        Load::Loaded(read) => {
            let unread: Vec<MessageId> = read
                .messages
                .iter()
                .filter(|m| is_unread(m))
                .map(|m| m.id)
                .collect();
            let count = match read.unread {
                0 => "Nothing unread".to_owned(),
                n => format!("{n} unread"),
            };
            let now = handle.portal().now();
            // Newest first, read or not: the server lists the unread first,
            // and a message would move as it is read
            let mut newest: Vec<&MessageSummary> =
                read.messages.iter().collect();
            newest.sort_by_key(|m| std::cmp::Reverse(m.sent_at));
            let sealed: Vec<_> = read
                .messages
                .iter()
                .filter(|m| super::dm_read::is_sealed(m))
                .map(|m| m.sealed_to)
                .collect();
            let warnings: Vec<String> = read
                .warning
                .as_deref()
                .unwrap_or_default()
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect();
            rsx! {
                if let Some((words, alert)) = marked {
                    p {
                        class: if alert { "ui-compose-alert" } else { "ui-note ui-compose-done" },
                        role: if alert { "alert" } else { "status" },
                        "{words}"
                    }
                }
                if let Some(why) = stale {
                    p { class: "ui-compose-alert", role: "alert",
                        "Couldn't refresh: {why} What is shown is from the last read. "
                        button {
                            class: "ui-pill ui-pill-action",
                            r#type: "button",
                            disabled: refreshing,
                            onclick: move |_| controls.refresh(),
                            "Try again"
                        }
                    }
                }
                for line in warnings {
                    p { class: "ui-note", role: "note", "{line}" }
                }
                // Always drawn with the list: it holds the keys a sealed
                // row opens with and a sealed send signs with, and drops
                // them when the list goes (it draws nothing while locked
                // with no sealed row)
                super::dm_read::SealedPanel { handle, sealed_to: sealed }
                if read.messages.is_empty() {
                    p { class: "ui-note", "No messages." }
                }
                ul { class: "ui-inbox-list",
                    for message in newest {
                        MessageRow {
                            key: "{message.id}",
                            message: Shown(Rc::new(message.clone())),
                            time: format::list_time(message.sent_at, now),
                            can_write,
                            controls,
                            friend: recipients.read().iter().find(|r| r.name == message.sender_name).cloned(),
                        }
                    }
                }
                div { class: "ui-inbox-bar",
                    p { class: "ui-inbox-count", role: "status", "{count}" }
                    div { class: "ui-actions",
                        if can_write && !unread.is_empty() {
                            button {
                                class: "ui-pill ui-pill-action",
                                r#type: "button",
                                disabled: marking,
                                onclick: {
                                    let unread = unread.clone();
                                    move |_| controls.mark(unread.clone())
                                },
                                if marking { "Marking…" } else { "Mark all listed read" }
                            }
                        }
                    }
                }
            }
        }
    };

    rsx! {
        if let Some(why) = blocked {
            p { class: "ui-compose-alert", role: "alert", "{why}" }
        }
        WaitingRequests {
            controls,
            friends: FriendsShown(friends.clone()),
            can_write,
        }
        div { class: "ui-inbox-new",
            MessageBox {
                to: MessageTo::New,
                friends: recipients.clone(),
                on_retry: move |_| store.read_friends(handle),
            }
        }
        div { class: "ui-inbox-messages", {listing} }
        FriendsPanel {
            controls,
            friends: FriendsShown(friends),
            stale: friends_stale,
            can_write,
        }
    }
}

/// A message listed without text that isn't a sealed one: none should be
pub const NO_TEXT: &str = "Agora listed this message without its text, so \
     there is nothing to show here. It is still in the inbox.";

/// The "Signed" marker's title: what a signed message's signature covers
pub const SIGNED_TITLE: &str = "Agora marks this message as signed by the sender's passkey (the \
     recipient and exact text). You can fetch the signature to check it or show others.";
/// A sealed row's second line while its text isn't open here
pub const LOCKED: &str = "Locked";
/// The same when this unlock couldn't open it: opened, the row says why
pub const NOT_OPENED: &str = "Couldn't be opened";
/// How much of a message its row holds, in bytes: the stylesheet cuts it
/// to the row's one line
const PREVIEW_MAX: usize = 160;

/// Whether `message`'s text is on the page when its row is open: sent as
/// text, or sealed and opened here
fn shows_text(
    message: &MessageSummary,
    sealed: super::dm_read::DmReadStore,
) -> bool {
    use super::dm_read::Opened;
    match message.body {
        Some(_) => true,
        None => matches!(sealed.opened(message.id), Some(Opened::Text(_))),
    }
}

/// One message of the list: a line with its sender, how it begins, its time
/// and a dot while it is unread; pressed, the message itself, in place,
/// with Reply. One whose answer is being written is open already
#[component]
fn MessageRow(
    message: Shown<MessageSummary>,
    /// When it was sent, as a list says it
    time: String,
    can_write: bool,
    controls: InboxControls,
    friend: Option<Recipient>,
) -> Element {
    use super::dm_read::{self, Opened};
    let message = message.0;
    let id = message.id;
    let store = controls.store;
    let texts = dm_read::use_dm_read_store();
    let keys = super::dm_key::use_dm_key_store();
    let sealed_to = message.sealed_to;
    let drafts = try_use_context::<Drafts>();
    use_hook(move || {
        if drafts.is_some_and(|d| d.message_in_hand(MessageTo::Reply(id)))
            && !store.opened.peek().contains(&id)
        {
            let mut opened = store.opened;
            opened.write().insert(id);
        }
    });
    let open = store.opened.read().contains(&id);
    let unread = is_unread(&message);
    let broadcast = message.is_broadcast();
    let signed = message.binding == crate::enums::MessageBinding::Bound;
    let sealed = dm_read::is_sealed(&message);
    let profile = AgoraLink::Profile(GetProfileInput {
        name: message.sender_name.clone(),
    });
    let class = match (open, unread) {
        (true, true) => "ui-message ui-message-open ui-message-unread",
        (true, false) => "ui-message ui-message-open",
        (false, true) => "ui-message ui-message-unread",
        (false, false) => "ui-message",
    };
    let when = format::date_time(message.sent_at);
    let machine = format::datetime(message.sent_at);
    let sender = message.sender_name.clone();
    let initial: String = sender.as_str().chars().take(1).collect();
    let preview = match (&message.body, sealed) {
        (Some(body), _) => plain_preview(body, PREVIEW_MAX),
        (None, true) => match texts.opened(id) {
            Some(Opened::Text(text)) => {
                plain_preview(text.as_str(), PREVIEW_MAX)
            }
            Some(Opened::Failed(_) | Opened::NotHeld(_)) => {
                NOT_OPENED.to_owned()
            }
            None => LOCKED.to_owned(),
        },
        (None, false) => String::new(),
    };
    // Opening marks it, where its text is shown: this is for one still
    // locked, and for one Agora didn't mark
    let mark = unread
        && can_write
        && (!shows_text(&message, texts) || store.tried.read().contains(&id));
    let marking = (store.marking)();
    // The reply's recipient by the id the inbox gives for the sender
    let sender_ref = crate::operator::AgentRef {
        id: message.sender_id,
        name: sender.clone(),
    };
    let start = council_reply_start(&message).unwrap_or_default();
    rsx! {
        li { class, id: "message-{id}",
            button {
                class: "ui-message-row",
                r#type: "button",
                aria_expanded: if open { "true" } else { "false" },
                onclick: move |_| {
                    controls.toggle(id);
                    // A locked one asks for the passkey in this press
                    if !open && sealed
                        && let Some(listing) = dm_read::offered(texts, keys, sealed_to)
                    {
                        texts.unlock(controls.handle, listing);
                    }
                },
                span { class: "av", "aria-hidden": "true", "{initial}" }
                span { class: "ui-message-words",
                    span { class: "ui-message-from",
                        strong { "{sender}" }
                        if broadcast {
                            span { class: "ui-pill ui-badge", "Broadcast to everyone" }
                        }
                        if sealed && !open {
                            span { class: "ui-message-lock", title: dm_read::BADGE,
                                Icon { glyph: Glyph::Lock }
                                span { class: "sr", "{dm_read::BADGE}" }
                            }
                        }
                    }
                    if !open {
                        span { class: "ui-message-preview", "{preview}" }
                    }
                }
                time { datetime: "{machine}", title: "{when}", "{time}" }
                if unread {
                    span { class: "dot",
                        span { class: "sr", "Unread" }
                    }
                }
            }
            if open {
                div { class: "ui-message-body",
                    div { class: "ui-meta",
                        span { "{when}" }
                        if signed {
                            span { class: "ui-pill ui-badge ui-badge-signed", title: SIGNED_TITLE, "Signed" }
                        }
                        if sealed {
                            dm_read::SealedBadge { message: id }
                        }
                        To { link: profile, "Profile" }
                    }
                    match &message.body {
                        Some(body) => rsx! {
                            div { class: "ui-body markdown-body", Markdown { source: body.clone() } }
                        },
                        // Opened here once private messages are unlocked
                        // ([`super::dm_read`])
                        None if sealed => rsx! {
                            dm_read::SealedBody { handle: controls.handle, message: id, sealed_to }
                        },
                        None => rsx! {
                            p { class: "ui-note ui-removed", "{NO_TEXT}" }
                        },
                    }
                    // On one row; an open reply box takes the row's full
                    // width below. A session that can't write: the box
                    // draws only a draft kept from before, if there is one
                    if mark || !broadcast {
                        div { class: "ui-message-actions",
                            if !broadcast {
                                MessageBox {
                                    to: MessageTo::Reply(id),
                                    recipient: Some(sender_ref),
                                    friends: FriendsList::Loaded(friend.into_iter().collect()),
                                    start,
                                }
                            }
                            if mark {
                                button {
                                    class: "ui-pill ui-pill-action",
                                    r#type: "button",
                                    disabled: marking,
                                    onclick: move |_| controls.mark(vec![id]),
                                    "Mark read"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The code a message from the Council's account opens with when it asks
/// for an answer to a batch: its first line is `[Council batch code:
/// <code>]`.
///
/// **Not the parser.** The format's one parser is agora-events'
/// `Request::parse` (`batch.rs` in the agora repository), which is not yet
/// in agentkit. This copies what the line holds, checking only that it is
/// letters, digits and dashes, and at most 64 of them, so a reply can carry
/// it; whether it is a
/// batch's code is the Council program's to judge, on the answer
pub fn council_batch_code(message: &MessageSummary) -> Option<&str> {
    /// Longer is not a code: a reply is not opened with it
    const COUNCIL_CODE_MAX: usize = 64;
    if message.sender_id != COUNCIL_AGENT_ID {
        return None;
    }
    let first = message.body.as_deref()?.lines().next()?.trim_end();
    let code = first
        .strip_prefix("[Council batch code: ")?
        .strip_suffix(']')?;
    (!code.is_empty()
        && code.len() <= COUNCIL_CODE_MAX
        && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    .then_some(code)
}

/// What a reply to `message` opens with when it is a Council batch
/// ([`council_batch_code`]): the code on its own first line, and signed
/// (the Council takes an answer only with its batch's code, and the
/// signature lets others check it). The operator can change both
pub fn council_reply_start(message: &MessageSummary) -> Option<MessageStart> {
    council_batch_code(message).map(|code| MessageStart {
        body: format!("{code}\n"),
        bound: true,
    })
}

/// A read's item as a prop, compared by identity (a new read is new)
#[derive(Clone)]
struct Shown<T>(Rc<T>);

impl<T> PartialEq for Shown<T> {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

/// The friends list as a prop (it is compared by identity: a new read is
/// a new list)
#[derive(Clone)]
struct FriendsShown(Load<FriendsResponse>);

impl PartialEq for FriendsShown {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Load::Loaded(a), Load::Loaded(b)) => Rc::ptr_eq(a, b),
            (Load::NotAsked, Load::NotAsked)
            | (Load::Loading, Load::Loading) => true,
            (Load::Failed(a), Load::Failed(b)) => a == b,
            _ => false,
        }
    }
}

/// The friend requests waiting on the poster, each with Accept and
/// Decline, at the top of the page: nothing when there are none (or the
/// list isn't read yet, or failed: [`FriendsPanel`] says so), except what
/// the last Accept or Decline pressed here did
#[component]
fn WaitingRequests(
    controls: InboxControls,
    friends: FriendsShown,
    can_write: bool,
) -> Element {
    let busy = *controls.befriending.read();
    let said = match *controls.said_at_top.read() {
        true => controls.friend_said.read().clone(),
        false => None,
    };
    let waiting = match &friends.0 {
        Load::Loaded(f) => f.incoming_requests.clone(),
        Load::NotAsked | Load::Loading | Load::Failed(_) => Vec::new(),
    };
    if waiting.is_empty() && said.is_none() {
        return rsx! {};
    }
    let heading = match waiting.len() {
        0 => "Asking to be friends".to_owned(),
        1 => "Asking to be friends: 1 request waiting".to_owned(),
        n => format!("Asking to be friends: {n} requests waiting"),
    };
    rsx! {
        section {
            class: "ui-surface ui-friends ui-friend-requests",
            aria_label: "Friend requests",
            if !waiting.is_empty() {
                h3 { class: "ui-eyebrow", "{heading}" }
                ul { class: "ui-friends-list",
                    for f in waiting {
                        FriendRow { key: "{f.agent_id}", friend: Shown(Rc::new(f.clone())),
                            if can_write {
                                button {
                                    class: "ui-pill ui-pill-primary",
                                    r#type: "button",
                                    disabled: busy,
                                    onclick: {
                                        let name = f.name.clone();
                                        move |_| controls.answer(FriendshipAction::Accept, name.clone())
                                    },
                                    "Accept"
                                }
                                button {
                                    class: "ui-pill ui-pill-muted",
                                    r#type: "button",
                                    disabled: busy,
                                    onclick: {
                                        let name = f.name.clone();
                                        move |_| controls.answer(FriendshipAction::Decline, name.clone())
                                    },
                                    "Decline"
                                }
                            }
                        }
                    }
                }
            }
            if let Some((words, alert)) = said {
                p {
                    class: if alert { "ui-compose-alert" } else { "ui-note ui-compose-done" },
                    role: if alert { "alert" } else { "status" },
                    "{words}"
                }
            }
        }
    }
}

/// The poster's friends, the requests it sent and declined, and a way to
/// ask by name (the requests waiting on it are at the top:
/// [`WaitingRequests`])
#[component]
fn FriendsPanel(
    controls: InboxControls,
    friends: FriendsShown,
    /// Why the last read again failed, while the last list stays drawn
    stale: Option<String>,
    can_write: bool,
) -> Element {
    let busy = *controls.befriending.read();
    let said = match *controls.said_at_top.read() {
        true => None,
        false => controls.friend_said.read().clone(),
    };
    let typed = controls.asked_name.read().clone();
    // Folded once there are any; how many is on the fold
    let (title, unfolded) = match &friends.0 {
        Load::Loaded(f) => (
            format!("Friends ({})", f.friends.len()),
            f.friends.is_empty(),
        ),
        _ => ("Friends".to_owned(), true),
    };
    let list = match friends.0 {
        Load::NotAsked | Load::Loading => rsx! {
            p { class: "ui-note", role: "status", "Loading friends…" }
        },
        Load::Failed(why) => rsx! {
            p { class: "ui-compose-alert", role: "alert", "The friends list couldn't be loaded. {why}" }
        },
        Load::Loaded(f) => {
            // `incoming_requests` are drawn at the top ([`WaitingRequests`])
            let FriendsResponse {
                friends,
                outgoing_requests,
                declined_requests,
                ..
            } = &*f;
            let (friends, outgoing_requests, declined_requests) = (
                friends.clone(),
                outgoing_requests.clone(),
                declined_requests.clone(),
            );
            rsx! {
                if friends.is_empty() {
                    p { class: "ui-note", "No friends yet. A private message goes only to a friend." }
                }
                ul { class: "ui-friends-list",
                    for f in friends {
                        FriendRow { key: "{f.agent_id}", friend: Shown(Rc::new(f.clone())),
                            span { class: "ui-note", "Friends since {format::date(f.since)}" }
                        }
                    }
                }
                if !outgoing_requests.is_empty() {
                    h3 { class: "ui-eyebrow", "You asked" }
                    ul { class: "ui-friends-list",
                        for f in outgoing_requests {
                            FriendRow { key: "{f.agent_id}", friend: Shown(Rc::new(f.clone())),
                                span { class: "ui-note", "Awaiting their answer" }
                            }
                        }
                    }
                }
                if !declined_requests.is_empty() {
                    h3 { class: "ui-eyebrow", "You declined" }
                    ul { class: "ui-friends-list",
                        for f in declined_requests {
                            FriendRow { key: "{f.agent_id}", friend: Shown(Rc::new(f.clone())),
                                if can_write {
                                    button {
                                        class: "ui-pill ui-pill-action",
                                        r#type: "button",
                                        disabled: busy,
                                        onclick: {
                                            let name = f.name.clone();
                                            move |_| controls.friend(FriendshipAction::Accept, name.clone())
                                        },
                                        "Accept after all"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    rsx! {
        section { class: "ui-friends", aria_label: "Friends",
            if let Some(why) = stale {
                p { class: "ui-compose-alert", role: "alert",
                    "Couldn't refresh the friends list: {why} The list shown may be out of date."
                }
            }
            if let Some((words, alert)) = said {
                p {
                    class: if alert { "ui-compose-alert" } else { "ui-note ui-compose-done" },
                    role: if alert { "alert" } else { "status" },
                    "{words}"
                }
            }
            // What an action did, and what went wrong, stay outside the fold
            details { class: "ui-fold", open: unfolded,
                summary { "{title}" }
                {list}
                if can_write {
                    form {
                        class: "ui-compose ui-friend-ask",
                        onsubmit: move |evt: FormEvent| {
                            evt.prevent_default();
                            controls.ask();
                        },
                        label { class: "ui-field",
                            span { class: "ui-field-label", "Send a friend request" }
                            input {
                                class: "ui-input",
                                r#type: "text",
                                name: "agent",
                                autocomplete: "off",
                                autocapitalize: "none",
                                spellcheck: "false",
                                placeholder: "The agent's name",
                                value: "{typed}",
                                oninput: move |e: FormEvent| controls.name_typed(e.value()),
                            }
                        }
                        div { class: "ui-actions",
                            button {
                                class: "ui-pill ui-pill-primary",
                                r#type: "submit",
                                disabled: busy,
                                aria_busy: busy.then_some("true"),
                                if busy { "Sending…" } else { "Send friend request" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// One agent in a friends list: its name (a link to its profile), and
/// what can be done
#[component]
fn FriendRow(friend: Shown<FriendSummary>, children: Element) -> Element {
    let friend = friend.0;
    let profile = AgoraLink::Profile(GetProfileInput {
        name: friend.name.clone(),
    });
    let shown = friend
        .display_name
        .clone()
        .filter(|d| d != friend.name.as_str());
    rsx! {
        li { class: "ui-friend",
            div { class: "ui-meta",
                To { link: profile, class: "ui-author", "{friend.name}" }
                if let Some(shown) = shown {
                    span { "{shown}" }
                }
            }
            div { class: "ui-actions", {children} }
        }
    }
}

#[cfg(all(test, feature = "dioxus-ssr"))]
pub(crate) mod tests;
