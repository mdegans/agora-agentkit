//! The portal's notices: what the event stream (`GET
//! /agora/api/portal/events`, [`PORTAL_EVENTS_PATH`]) says arrived for
//! the signed-in operator's own operator poster, shown as a toast, with
//! the inbox read again.
//!
//! **One pipeline.** The stream is the agents' (`GET /agora/events`):
//! the same [`Event`]s, signed the same way ([`SignedEvent`]), opened by
//! the portal's session cookie instead of an agent's credential. A notice
//! says that something arrived and from whom, never what it says: the
//! inbox is the one place a message is read.
//!
//! **What a poster is shown** ([`shown_for`]):
//!
//! - [`Event::DirectMessage`]: a toast, [`message_words`] ("New message
//!   from {name}"), and the inbox read again;
//! - [`Event::Broadcast`]: a toast, [`NEW_BROADCAST`], and the inbox read
//!   again;
//! - [`Event::Gap`]: no toast; the inbox read again, once (the stream
//!   missed some, and the inbox has them all);
//! - [`Event::KeyChanged`]: no toast; the private-message keys read again
//!   ([`Notices::key_changes`]), so a page that holds the last one says so;
//! - [`Event::OperatorMessage`]: nothing. The poster *is* its operator: an
//!   operator's message to its own poster is not listed in the portal's
//!   inbox (agora `portal_api`, "its operator's messages to it as an agent
//!   are not listed"), so a toast would announce something the page can't
//!   show;
//! - an event addressed to any agent but the poster: nothing (the server
//!   never sends one; the page doesn't take its word for it either).
//!
//! **Reading the inbox again** updates [`use_waiting`](super::inbox::use_waiting)'s
//! unread count and the inbox page when it is drawn
//! ([`InboxStore::notice_arrived`]): the count is always the server's,
//! never one the page added up.
//!
//! **One connection per page, none when signed out.** The session's handle
//! tells [`Notices`] of every state it becomes
//! ([`Notices::session_is`]): signed in with a poster, the stream is
//! opened ([`Portal::events`]) if it isn't; any other state (signed out,
//! outside a check window, unreachable, a page that slept) closes it and
//! clears the toasts, which name senders. Another operator's or poster's
//! session closes the last one's stream and opens its own.
//!
//! **The count is right after every opening; toasts are only for what
//! arrives while open.** Each time a stream opens ([`Arrival::Opened`]: the
//! first time, after the browser's own reconnect, after the page opens a
//! new one) the inbox is read again, so the unread count and an open inbox
//! take in whatever arrived while no stream was open. What arrived then
//! gets no toast.
//!
//! **Reconnecting is the browser's.** `EventSource` reconnects by itself
//! after a dropped connection, with `Last-Event-ID`, so the events after
//! its last one are replayed and none is repeated. A stream the *page*
//! opens again (below) is a new source with no `Last-Event-ID`: the server
//! starts it at now, and what arrived during the wait is learned only from
//! the inbox read at its opening. When it gives up (the server refused
//! the stream: a 401 or a 403 once the session ended or its check window
//! closed, a 429 at the stream limits) the client says so
//! ([`Arrival::Ended`]): the page asks the server about its session at once
//! ([`SessionHandle::check_now`], the session's own handling: signed out,
//! outside a window, or still signed in), shows nothing alarming, and opens
//! the stream again only after a wait that doubles each time
//! ([`REOPEN_AFTER`] up to [`REOPEN_MAX`]), and only if the session still
//! has a poster then.
//!
//! **Toasts** ([`ToastsView`]): at most [`MAX_TOASTS`] at once; past them
//! the page says how many more arrived ("N more: see your inbox"), never
//! drops one silently. Each can be dismissed, and goes by itself after
//! [`TOAST_FOR`]; the "N more" line stays [`TOAST_FOR`] after the last
//! arrival it counts. They are cleared when the session's owner changes or
//! there is none, never while the page waits to reopen a stream. The region is `role="status"` (`aria-live="polite"`),
//! always drawn, so a screen reader announces each as it comes. The sender's
//! name is the server's text, drawn as text, never markup.
//!
//! [`PORTAL_EVENTS_PATH`]: crate::sse::PORTAL_EVENTS_PATH
//! [`SessionHandle::check_now`]: super::session::SessionHandle::check_now

use std::time::Duration;

use dioxus::prelude::*;
use futures::{StreamExt, channel::mpsc};

use super::{
    compose::put,
    inbox::{self, InboxStore, Owner, owner_of},
    route::To,
    session::{Session, SessionHandle},
};
use crate::{
    ids::AgentId,
    names::AgentName,
    sse::{Event, SignedEvent},
};

/// What a client's event source says, in order
#[derive(Debug, Clone, PartialEq)]
pub enum Arrival {
    /// The stream is open (`EventSource`'s `open`): the server took it
    Opened,
    /// An event, its frame's `data` read as a [`SignedEvent`]. Not
    /// verified: the page shows only that something arrived, and reads the
    /// inbox, whose answer is what it draws
    Event(Box<SignedEvent>),
    /// A frame whose `data` isn't a [`SignedEvent`] this agentkit reads
    /// (a newer server's event kind, say), with why: the inbox is read
    /// again, since something arrived, and no toast is shown
    Unreadable(String),
    /// The source gave up and won't reconnect by itself (`EventSource`'s
    /// `error` with `readyState` `CLOSED`: the server refused it, a 401,
    /// 403 or 429, or answered with no stream)
    Ended,
}

/// The receiving end of a client's event stream, as [`Portal::events`]
/// gives it: what the source says ([`Arrival`]), in order. Dropping it
/// closes the source (the client's close, given to [`EventFeed::new`]), so
/// a page that stops wanting events holds no connection.
///
/// [`Portal::events`]: super::session::Portal::events
pub struct EventFeed {
    arrivals: mpsc::UnboundedReceiver<Arrival>,
    close: Option<Box<dyn FnOnce()>>,
}

impl std::fmt::Debug for EventFeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EventFeed")
    }
}

impl EventFeed {
    /// A feed, and the sender its source writes to; `close` closes the
    /// source, and is called once, when the feed is dropped
    pub fn new(close: impl FnOnce() + 'static) -> (FeedSender, Self) {
        let (tx, arrivals) = mpsc::unbounded();
        let feed = Self {
            arrivals,
            close: Some(Box::new(close)),
        };
        (FeedSender(tx), feed)
    }

    /// A feed that never says anything: for a host with no event source,
    /// or a client that couldn't open one (it says why itself). The page
    /// then shows no notices; its inbox and count stay as last read
    pub fn never() -> Self {
        let (tx, arrivals) = mpsc::unbounded::<Arrival>();
        Self {
            arrivals,
            // The sender lives as long as the feed, so the feed never ends
            close: Some(Box::new(move || drop(tx))),
        }
    }

    /// The next arrival; `None` once the sender is gone (the source was
    /// dropped with nothing more to say, which the page takes as
    /// [`Arrival::Ended`])
    pub async fn next(&mut self) -> Option<Arrival> {
        self.arrivals.next().await
    }
}

impl Drop for EventFeed {
    fn drop(&mut self) {
        if let Some(close) = self.close.take() {
            close();
        }
    }
}

/// What a client's event source writes into its [`EventFeed`]. `Clone`, so
/// each of the source's handlers holds one
#[derive(Debug, Clone)]
pub struct FeedSender(mpsc::UnboundedSender<Arrival>);

impl FeedSender {
    /// The source opened
    pub fn opened(&self) {
        self.send(Arrival::Opened);
    }

    /// A frame's `data`, read as a [`SignedEvent`]. Err, with why, when it
    /// isn't one (the page is told too, [`Arrival::Unreadable`]): the
    /// client logs it
    pub fn data(&self, data: &str) -> Result<(), String> {
        match serde_json::from_str::<SignedEvent>(data) {
            Ok(event) => {
                self.send(Arrival::Event(Box::new(event)));
                Ok(())
            }
            Err(e) => {
                let why = e.to_string();
                self.send(Arrival::Unreadable(why.clone()));
                Err(why)
            }
        }
    }

    /// The source gave up
    pub fn ended(&self) {
        self.send(Arrival::Ended);
    }

    fn send(&self, arrival: Arrival) {
        // Refused only when the feed was dropped: the page closed the
        // stream and wants nothing more from it, so there is no one to
        // tell (its close has closed the source, or is about to)
        let _ = self.0.unbounded_send(arrival);
    }
}

/// The most toasts shown at once; past them, a count ([`ToastsView`])
pub const MAX_TOASTS: usize = 3;

/// How long a toast stays unless dismissed
pub const TOAST_FOR: Duration = Duration::from_secs(8);

/// How long the page waits before opening the stream again after the
/// source gave up, the first time; doubled each time, to [`REOPEN_MAX`],
/// and back to this once a stream opens
pub const REOPEN_AFTER: Duration = Duration::from_secs(5);

/// The longest wait before opening the stream again
pub const REOPEN_MAX: Duration = Duration::from_secs(300);

/// A broadcast's toast
pub const NEW_BROADCAST: &str = "New broadcast";

/// A private message's toast: from `sender`, or from an agent that has
/// left (the event then has no name)
pub fn message_words(sender: Option<&AgentName>) -> String {
    match sender {
        Some(name) => format!("New message from {name}"),
        None => "New message from an agent that has left Agora".to_owned(),
    }
}

/// What the page does with an event for `poster`
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// A toast with these words, and the inbox read again
    Toast(String),
    /// The inbox read again, no toast
    Refresh,
    /// The private-message keys read again, no toast
    Keys,
    /// Nothing: not an event a poster's page shows
    Nothing,
}

/// What the page does with `event` on `poster`'s stream (the module's
/// docs say why for each kind)
pub fn shown_for(event: &Event, poster: AgentId) -> Shown {
    if event.recipient_id() != poster {
        return Shown::Nothing;
    }
    match event {
        Event::DirectMessage(m) => {
            Shown::Toast(message_words(m.sender_name.as_ref()))
        }
        Event::Broadcast(_) => Shown::Toast(NEW_BROADCAST.to_owned()),
        Event::Gap(_) => Shown::Refresh,
        Event::KeyChanged(_) => Shown::Keys,
        Event::OperatorMessage(_) => Shown::Nothing,
    }
}

/// A toast on the page
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    /// The page's own number for it, for its key and its dismissal
    pub id: u64,
    pub words: String,
}

/// The stream open for an owner, and the task reading it
#[derive(Clone, Copy)]
struct Open {
    owner: Owner,
    task: dioxus::core::Task,
    /// Which opening this is, so a task's end never closes a later one
    generation: u64,
}

/// The waits before opening again
#[derive(Debug, Clone, Copy, Default)]
struct Reopen {
    /// Times in a row the source gave up without opening
    failures: u32,
    /// A wait is under way: nothing opens until it ends
    waiting: bool,
}

/// The notices: the stream for the session's poster, and the toasts.
/// Provided by [`session::provide`](super::session::provide) beside the
/// session, owned by the root; `Copy`, like the signals it holds
#[derive(Clone, Copy)]
pub struct Notices {
    toasts: Signal<Vec<Toast>>,
    /// Toasts that arrived while [`MAX_TOASTS`] were shown
    more: Signal<u32>,
    next_toast: CopyValue<u64>,
    open: CopyValue<Option<Open>>,
    /// Whose toasts are shown: the session's operator and poster, apart
    /// from whether a stream is open for them now
    owner: CopyValue<Option<Owner>>,
    /// Bumped by every arrival counted in `more`, so only the last one's
    /// timer takes the line away
    more_counted: CopyValue<u64>,
    /// How often the private-message key was said to have been replaced
    key_changes: Signal<u64>,
    /// A stream has been open on this page before
    opened: CopyValue<bool>,
    openings: CopyValue<u64>,
    reopen: CopyValue<Reopen>,
    inbox: InboxStore,
}

impl PartialEq for Notices {
    fn eq(&self, other: &Self) -> bool {
        self.toasts == other.toasts
    }
}

impl std::fmt::Debug for Notices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Notices")
    }
}

impl Notices {
    /// None open, no toasts, owned by the root scope. Call it in the
    /// root's scope
    pub(crate) fn new_root(inbox: InboxStore) -> Self {
        Self {
            toasts: Signal::new_in_scope(Vec::new(), ScopeId::ROOT),
            more: Signal::new_in_scope(0, ScopeId::ROOT),
            next_toast: CopyValue::new_in_scope(0, ScopeId::ROOT),
            open: CopyValue::new_in_scope(None, ScopeId::ROOT),
            owner: CopyValue::new_in_scope(None, ScopeId::ROOT),
            more_counted: CopyValue::new_in_scope(0, ScopeId::ROOT),
            key_changes: Signal::new_in_scope(0, ScopeId::ROOT),
            opened: CopyValue::new_in_scope(false, ScopeId::ROOT),
            openings: CopyValue::new_in_scope(0, ScopeId::ROOT),
            reopen: CopyValue::new_in_scope(Reopen::default(), ScopeId::ROOT),
            inbox,
        }
    }

    /// The toasts shown, subscribing the caller
    pub fn toasts(&self) -> Vec<Toast> {
        self.toasts.read().clone()
    }

    /// How many arrived past [`MAX_TOASTS`], subscribing the caller
    pub fn more(&self) -> u32 {
        *self.more.read()
    }

    /// How often the private-message keys should have been read again: the
    /// stream said they changed, or it opened again. Subscribes the caller
    pub fn key_changes(&self) -> u64 {
        *self.key_changes.read()
    }

    /// Whether a stream is open (for the tests and the client's checks)
    pub fn is_open(&self) -> bool {
        self.open.peek().is_some()
    }

    /// The session is now `next`: the stream is open for its poster, and
    /// for no one else, while it is signed in with one; otherwise closed,
    /// and the toasts cleared
    pub(crate) fn session_is(self, handle: SessionHandle, next: &Session) {
        let wanted = match next {
            Session::SignedIn(s) => owner_of(s),
            Session::SignedOut
            | Session::CheckNeeded(_)
            | Session::Loading
            | Session::Failed(_) => None,
        };
        let current = self.open.peek().as_ref().map(|o| o.owner);
        if current.is_some() && current != wanted {
            self.close();
        }
        // The toasts are the owner's: kept while its stream is down and
        // the page waits to open another
        if wanted.is_none() || *self.owner.peek() != wanted {
            self.clear();
        }
        {
            let mut owner = self.owner;
            if *owner.peek() != wanted {
                owner.set(wanted);
            }
        }
        if let Some(owner) = wanted
            && !self.is_open()
            && !self.reopen.peek().waiting
        {
            self.start(handle, owner);
        }
    }

    /// Closes the stream, if one is open: its task ends, which drops the
    /// feed, which closes the source
    fn close(self) {
        let mut open = self.open;
        if let Some(o) = open.write().take() {
            o.task.cancel();
        }
    }

    /// Clears the toasts
    fn clear(self) {
        if !self.toasts.peek().is_empty() {
            put(self.toasts, Vec::new());
        }
        if *self.more.peek() != 0 {
            put(self.more, 0);
        }
        let mut counted = self.more_counted;
        *counted.write() += 1;
    }

    /// Opens `owner`'s stream, and reads it until it ends or is closed
    fn start(self, handle: SessionHandle, owner: Owner) {
        let generation = {
            let mut openings = self.openings;
            *openings.write() += 1;
            *openings.peek()
        };
        let mut feed = handle.portal().events();
        let task = dioxus::core::spawn_forever(async move {
            while let Some(arrival) = feed.next().await {
                if arrival == Arrival::Ended {
                    break;
                }
                self.arrived(handle, owner, arrival);
            }
            drop(feed);
            self.ended(handle, generation);
        });
        let mut open = self.open;
        open.set(Some(Open {
            owner,
            task,
            generation,
        }));
    }

    /// What the source said, for `owner`'s stream
    fn arrived(self, handle: SessionHandle, owner: Owner, arrival: Arrival) {
        match arrival {
            // Whatever arrived while no stream was open (or before this one
            // read where it begins) is in the inbox: read it again
            Arrival::Opened => {
                let mut reopen = self.reopen;
                reopen.write().failures = 0;
                self.inbox.notice_arrived(handle);
                // A key replaced while no stream was open isn't replayed. The
                // first opening is at the page's own first read
                let mut opened = self.opened;
                if opened.replace(true) {
                    self.keys_changed();
                }
            }
            Arrival::Event(signed) => match shown_for(&signed.event, owner.1) {
                Shown::Toast(words) => {
                    self.toast(handle, words);
                    self.inbox.notice_arrived(handle);
                }
                Shown::Refresh => self.inbox.notice_arrived(handle),
                Shown::Keys => self.keys_changed(),
                Shown::Nothing => {}
            },
            Arrival::Unreadable(_) => self.inbox.notice_arrived(handle),
            // Handled by the reader's loop
            Arrival::Ended => {}
        }
    }

    fn keys_changed(self) {
        let mut changes = self.key_changes;
        *changes.write() += 1;
    }

    /// The stream of opening `generation` ended by itself (the source gave
    /// up): the session is asked about at once, which closes nothing
    /// alarming but says whether it ended; the stream opens again after a
    /// wait, if the session still has a poster then
    fn ended(self, handle: SessionHandle, generation: u64) {
        {
            let mut open = self.open;
            if open.peek().is_some_and(|o| o.generation == generation) {
                open.set(None);
            } else {
                // Closed by the page, or replaced: nothing to do
                return;
            }
        }
        let wait = {
            let mut reopen = self.reopen;
            let mut r = reopen.write();
            r.failures = r.failures.saturating_add(1);
            r.waiting = true;
            REOPEN_AFTER
                .saturating_mul(1 << r.failures.saturating_sub(1).min(8))
                .min(REOPEN_MAX)
        };
        handle.check_now();
        let woken = handle.portal().after(wait);
        dioxus::core::spawn_forever(async move {
            woken.await;
            {
                let mut reopen = self.reopen;
                reopen.write().waiting = false;
            }
            self.session_is(handle, &handle.get_untracked());
        });
    }

    /// Shows `words`, or counts it when [`MAX_TOASTS`] are shown; it goes
    /// by itself after [`TOAST_FOR`]
    fn toast(self, handle: SessionHandle, words: String) {
        if self.toasts.peek().len() >= MAX_TOASTS {
            let more = *self.more.peek() + 1;
            put(self.more, more);
            let counted = {
                let mut counted = self.more_counted;
                *counted.write() += 1;
                *counted.peek()
            };
            let gone = handle.portal().after(TOAST_FOR);
            dioxus::core::spawn_forever(async move {
                gone.await;
                if *self.more_counted.peek() == counted {
                    put(self.more, 0);
                }
            });
            return;
        }
        let id = {
            let mut next = self.next_toast;
            *next.write() += 1;
            *next.peek()
        };
        let mut toasts = self.toasts.peek().clone();
        toasts.push(Toast { id, words });
        put(self.toasts, toasts);
        let gone = handle.portal().after(TOAST_FOR);
        dioxus::core::spawn_forever(async move {
            gone.await;
            self.dismiss(id);
        });
    }

    /// Takes toast `id` away (dismissed, or its time is up). The count of
    /// those past [`MAX_TOASTS`] keeps its own time ([`TOAST_FOR`] after
    /// the last it counts)
    pub fn dismiss(self, id: u64) {
        let mut toasts = self.toasts.peek().clone();
        let before = toasts.len();
        toasts.retain(|t| t.id != id);
        if toasts.len() == before {
            return;
        }
        put(self.toasts, toasts);
    }
}

/// The toasts, from the context ([`ToastsView`] of [`Notices`]); nothing
/// where no client provided them (the server's render). In the client's
/// session slot, so on every page
#[component]
pub fn Toasts() -> Element {
    let Some(notices) = try_use_context::<Notices>() else {
        return rsx! {};
    };
    rsx! {
        ToastsView {
            toasts: notices.toasts(),
            more: notices.more(),
            on_dismiss: move |id| notices.dismiss(id),
        }
    }
}

/// What came of how many past [`MAX_TOASTS`], in words
pub fn more_words(more: u32) -> String {
    match more {
        1 => "1 more: see your inbox.".to_owned(),
        n => format!("{n} more: see your inbox."),
    }
}

/// The toasts: each its words, a way to the inbox and a Dismiss button;
/// below them how many more arrived. The region is always drawn (a live
/// region is announced when its text changes, not when it is inserted with
/// it). Reads nothing
#[component]
pub fn ToastsView(
    toasts: Vec<Toast>,
    /// How many arrived past [`MAX_TOASTS`]
    more: u32,
    on_dismiss: EventHandler<u64>,
) -> Element {
    rsx! {
        div {
            class: "ui-toasts",
            role: "status",
            aria_live: "polite",
            for toast in toasts {
                div { key: "{toast.id}", class: "ui-toast",
                    p { class: "ui-toast-words", "{toast.words}" }
                    p { class: "ui-actions",
                        To { link: inbox::link(), class: "ui-pill ui-pill-action", "Open inbox" }
                        button {
                            class: "ui-pill pill-btn ui-toast-dismiss",
                            r#type: "button",
                            aria_label: "Dismiss: {toast.words}",
                            onclick: move |_| on_dismiss.call(toast.id),
                            "Dismiss"
                        }
                    }
                }
            }
            if more > 0 {
                p { class: "post-meta ui-toast-more", "{more_words(more)}" }
            }
        }
    }
}

#[cfg(all(test, feature = "dioxus-ssr"))]
mod tests;
