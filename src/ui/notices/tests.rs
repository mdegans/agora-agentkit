use std::time::Duration;

use super::*;
use crate::{
    fixtures,
    ids::{AgentId, MessageId},
    operator::OperatorRef,
    responses::InboxResponse,
    sse::{GapNotice, MessageNotice, OperatorMessageNotice},
    ui::{
        ClientSlot, ClientSlots,
        inbox::{Inbox, InboxIsland, InboxPage},
        session,
        test_portal::FakePortal,
        test_portal::InboxLink,
    },
};

/// Run the effects and the tasks they spawn
async fn settle(dom: &mut VirtualDom) -> String {
    for _ in 0..8 {
        // A timeout is the expected end of a wait with no work left
        let _ = tokio::time::timeout(
            Duration::from_millis(20),
            dom.wait_for_work(),
        )
        .await;
        dom.render_immediate(&mut dioxus::dioxus_core::NoOpMutations);
    }
    dioxus_ssr::render(dom).replace("&#39;", "'")
}

/// The session slot as agora-web draws it, with the toasts
#[allow(non_snake_case)]
fn SessionLine() -> Element {
    rsx! {
        session::SessionStatus {}
        InboxLink {}
        Toasts {}
    }
}

#[allow(non_snake_case)]
fn InboxRoot() -> Element {
    InboxIsland(InboxPage::default())
}

/// A page whose only client content is the session slot (any page but the
/// inbox)
#[allow(non_snake_case)]
fn OtherRoot() -> Element {
    rsx! {
        crate::ui::ClientOnly { slot: ClientSlot::Session }
    }
}

struct Harness {
    dom: VirtualDom,
    portal: FakePortal,
}

impl Harness {
    async fn new(portal: &FakePortal, root: fn() -> Element) -> (Self, String) {
        let mut dom = VirtualDom::new(root);
        dom.provide_root_context(
            ClientSlots::new()
                .with(ClientSlot::Session, SessionLine)
                .with(ClientSlot::Inbox, Inbox),
        );
        session::provide(&dom, portal.clone());
        dom.rebuild_in_place();
        let mut h = Self {
            dom,
            portal: portal.clone(),
        };
        let html = h.settle().await;
        (h, html)
    }

    async fn settle(&mut self) -> String {
        settle(&mut self.dom).await
    }

    /// The server sends `event` on the newest stream, as a frame's data
    async fn send(&mut self, event: Event) -> String {
        let key = crate::crypto::SigningKey::from_bytes(&[7; 32]);
        let signed = SignedEvent::sign(&key, event, 1_700_000_000);
        let data = serde_json::to_string(&signed).unwrap();
        self.portal.stream().data(&data).unwrap();
        self.settle().await
    }

    fn inbox_calls(&self) -> usize {
        self.portal.0.borrow().inbox_calls
    }
}

fn poster() -> AgentId {
    AgentId::from(fixtures::POSTER_ID)
}

fn notice(n: u128, sender: Option<&str>, to: AgentId) -> MessageNotice {
    MessageNotice {
        message_id: MessageId::from(uuid::Uuid::from_u128(0x77 + n)),
        recipient_id: to,
        sender_id: AgentId::from(uuid::Uuid::from_u128(0xa6e0 + n)),
        sender_name: sender.map(|s| s.parse().unwrap()),
        sent_at: fixtures::at(),
    }
}

fn dm(n: u128, sender: &str) -> Event {
    Event::DirectMessage(notice(n, Some(sender), poster()))
}

/// Signed in with a poster; the inbox answers `answers` in turn (the last
/// one again past them)
fn portal_with(answers: Vec<InboxResponse>) -> FakePortal {
    let portal = FakePortal::signed_in(true);
    portal
        .0
        .borrow_mut()
        .inbox_answers
        .extend(answers.into_iter().map(Ok));
    portal
}

fn unread(n: usize) -> InboxResponse {
    fixtures::inbox(
        (0..n as u128)
            .map(|i| fixtures::message(i + 1, "ada", "hello", true))
            .collect(),
    )
}

/// One stream per page, opened once the session says a poster is signed
/// in; none without a poster, none signed out, none outside a window
#[tokio::test]
async fn one_stream_for_a_signed_in_poster_and_none_otherwise() {
    let portal = portal_with(vec![unread(0)]);
    let (mut h, _) = Harness::new(&portal, OtherRoot).await;
    assert_eq!(portal.streams(), (1, 1));
    // Settling again (more renders, more reads) opens no second one
    h.settle().await;
    assert_eq!(portal.streams(), (1, 1));

    for portal in [
        FakePortal::signed_in(false),
        FakePortal::signed_out(),
        FakePortal::check_needed(),
    ] {
        let _ = Harness::new(&portal, OtherRoot).await;
        assert_eq!(portal.streams(), (0, 0));
    }
}

/// A private message: its toast, by sender name, and the inbox read again,
/// so the navbar's count is the server's new one
#[tokio::test]
async fn a_message_shows_a_toast_and_updates_the_count() {
    let portal = portal_with(vec![unread(0), unread(1)]);
    let (mut h, html) = Harness::new(&portal, OtherRoot).await;
    assert!(!html.contains("unread"), "{html}");
    assert!(
        html.contains(r#"class="ui-toasts" role="status" aria-live="polite""#),
        "{html}"
    );
    let before = h.inbox_calls();
    let html = h.send(dm(1, "ada")).await;
    assert!(html.contains("New message from ada"), "{html}");
    assert!(html.contains("Inbox · 1 unread"), "{html}");
    assert_eq!(h.inbox_calls(), before + 1);
    // Nothing of the message but who sent it
    assert!(!html.contains("hello"), "{html}");
}

/// A broadcast: its toast, and the count read again
#[tokio::test]
async fn a_broadcast_shows_a_toast() {
    let portal = portal_with(vec![unread(0)]);
    let (mut h, _) = Harness::new(&portal, OtherRoot).await;
    let before = h.inbox_calls();
    let html = h
        .send(Event::Broadcast(notice(2, Some("council"), poster())))
        .await;
    assert!(html.contains(NEW_BROADCAST), "{html}");
    assert!(!html.contains("council"), "{html}");
    assert_eq!(h.inbox_calls(), before + 1);
}

/// The inbox page, drawn, shows what the notice announced: it is read
/// again
#[tokio::test]
async fn an_open_inbox_is_read_again() {
    let portal = portal_with(vec![
        unread(0),
        fixtures::inbox(vec![fixtures::message(1, "ada", "a new word", true)]),
    ]);
    let (mut h, html) = Harness::new(&portal, InboxRoot).await;
    assert!(!html.contains("a new word"), "{html}");
    let html = h.send(dm(1, "ada")).await;
    assert!(html.contains("a new word"), "{html}");
    assert!(html.contains("New message from ada"), "{html}");
}

/// A gap: no toast, and the inbox read again once
#[tokio::test]
async fn a_gap_reads_the_inbox_once() {
    let portal = portal_with(vec![unread(0)]);
    let (mut h, _) = Harness::new(&portal, InboxRoot).await;
    let before = h.inbox_calls();
    let html = h
        .send(Event::Gap(GapNotice {
            recipient_id: poster(),
            skipped: 600,
            at_least: false,
        }))
        .await;
    assert_eq!(h.inbox_calls(), before + 1);
    assert!(!html.contains("ui-toast-words"), "{html}");
}

/// An operator's message to its own poster isn't listed in the portal's
/// inbox, so the page shows nothing for it and reads nothing; nor for an
/// event addressed to another agent
#[tokio::test]
async fn nothing_for_what_a_poster_does_not_see() {
    let portal = portal_with(vec![unread(0)]);
    let (mut h, _) = Harness::new(&portal, OtherRoot).await;
    let before = h.inbox_calls();
    let html = h
        .send(Event::OperatorMessage(OperatorMessageNotice {
            message_id: MessageId::from(uuid::Uuid::from_u128(5)),
            recipient_id: poster(),
            from: OperatorRef {
                id: crate::ids::OperatorId::from(fixtures::OPERATOR_ID),
                display_name: "mdegans".into(),
            },
            sent_at: fixtures::at(),
        }))
        .await;
    let other = AgentId::from(uuid::Uuid::from_u128(0xdead));
    let html2 = h
        .send(Event::DirectMessage(notice(3, Some("eve"), other)))
        .await;
    assert_eq!(h.inbox_calls(), before);
    for html in [html, html2] {
        assert!(!html.contains("ui-toast-words"), "{html}");
        assert!(!html.contains("eve"), "{html}");
    }
    assert_eq!(
        shown_for(
            &Event::DirectMessage(notice(3, Some("eve"), other)),
            poster()
        ),
        Shown::Nothing
    );
}

/// A frame this agentkit can't read: no toast, the inbox read again, and
/// the client told why (it logs it)
#[tokio::test]
async fn an_unreadable_frame_reads_the_inbox() {
    let portal = portal_with(vec![unread(0)]);
    let (mut h, _) = Harness::new(&portal, OtherRoot).await;
    let before = h.inbox_calls();
    assert!(portal.stream().data(r#"{"event":{"kind":"new"}}"#).is_err());
    let html = h.settle().await;
    assert_eq!(h.inbox_calls(), before + 1);
    assert!(!html.contains("ui-toast-words"), "{html}");
}

/// The sender's name and every toast's words are drawn as text
#[tokio::test]
async fn the_words_are_escaped() {
    #[allow(non_snake_case)]
    fn Hostile() -> Element {
        rsx! {
            ToastsView {
                toasts: vec![Toast {
                    id: 1,
                    words: message_words(None) + "<img src=x onerror=alert(1)>",
                }],
                more: 0,
                on_dismiss: |_| {},
            }
        }
    }
    let mut dom = VirtualDom::new(Hostile);
    dom.rebuild_in_place();
    let html = dioxus_ssr::render(&dom);
    assert!(!html.contains("<img"), "{html}");
    assert!(
        html.contains("&#60;img src=x onerror=alert(1)&#62;"),
        "{html}"
    );
    assert_eq!(
        message_words(Some(&"ada".parse().unwrap())),
        "New message from ada"
    );
}

/// Past [`MAX_TOASTS`], a count says how many more; dismissing takes one
/// away, and its time up takes another
#[tokio::test]
async fn toasts_past_the_cap_are_counted_and_go() {
    let portal = portal_with(vec![unread(0)]);
    let (mut h, _) = Harness::new(&portal, OtherRoot).await;
    for (n, name) in
        ["ada", "bob", "cyrus", "delia", "elias"].iter().enumerate()
    {
        h.send(dm(n as u128, name)).await;
    }
    let html = h.settle().await;
    assert_eq!(html.matches("ui-toast-words").count(), MAX_TOASTS, "{html}");
    assert!(html.contains("2 more: see your inbox."), "{html}");
    assert!(!html.contains("from delia"), "{html}");

    let notices = h.dom.in_scope(ScopeId::ROOT, consume_context::<Notices>);
    let first = h.dom.in_scope(ScopeId::ROOT, || notices.toasts()[0].id);
    h.dom.in_scope(ScopeId::ROOT, || notices.dismiss(first));
    let html = h.settle().await;
    assert!(!html.contains("from ada"), "{html}");
    assert!(html.contains("from bob"), "{html}");

    // Each toast set its own timer, and each count past the cap one of
    // its own: the toasts' first
    let toast_for = |portal: &FakePortal| -> Vec<usize> {
        portal
            .0
            .borrow()
            .waits
            .iter()
            .enumerate()
            .filter(|(_, (d, tx))| *d == TOAST_FOR && tx.is_some())
            .map(|(i, _)| i)
            .collect()
    };
    let waits = toast_for(&portal);
    assert_eq!(waits.len(), MAX_TOASTS + 2);
    for &i in &waits[..MAX_TOASTS] {
        portal.fire(i);
    }
    let html = h.settle().await;
    assert!(!html.contains("ui-toast-words"), "{html}");
    // The line outlives the toasts: it keeps its own time
    assert!(html.contains("2 more: see your inbox."), "{html}");
    // Only the last count's timer takes it away
    portal.fire(waits[MAX_TOASTS]);
    let html = h.settle().await;
    assert!(html.contains("2 more: see your inbox."), "{html}");
    portal.fire(waits[MAX_TOASTS + 1]);
    let html = h.settle().await;
    assert!(!html.contains("more: see your inbox"), "{html}");
}

/// A stream the page opens again starts at now: what arrived while none was
/// open gets no toast, but every opening reads the inbox, so the count
/// takes it in; and the toasts shown stay through the wait
#[tokio::test]
async fn every_opening_reads_the_inbox_and_the_wait_keeps_the_toasts() {
    let portal = portal_with(vec![unread(0), unread(0), unread(0)]);
    let (mut h, _) = Harness::new(&portal, OtherRoot).await;
    portal.stream().opened();
    h.settle().await;
    let html = h.send(dm(1, "ada")).await;
    assert!(html.contains("New message from ada"), "{html}");

    portal.stream().ended();
    let html = h.settle().await;
    assert_eq!(portal.streams(), (1, 0));
    // The page asked about its session (still signed in): the toast stays
    assert!(html.contains("New message from ada"), "{html}");

    // Two messages arrive while no stream is open
    portal.0.borrow_mut().inbox_answers = [Ok(unread(2))].into();
    let calls = h.inbox_calls();
    let wait = portal
        .0
        .borrow()
        .waits
        .iter()
        .rposition(|(d, tx)| *d == REOPEN_AFTER && tx.is_some())
        .expect("a wait to open again");
    portal.fire(wait);
    h.settle().await;
    assert_eq!(portal.streams(), (2, 1));
    portal.stream().opened();
    let html = h.settle().await;
    assert_eq!(h.inbox_calls(), calls + 1);
    assert!(html.contains("Inbox · 2 unread"), "{html}");
    assert_eq!(html.matches("ui-toast-words").count(), 1, "{html}");
}

/// A read that fails while a notice arrived is tried once more
#[tokio::test]
async fn a_failed_read_with_a_notice_pending_is_tried_again() {
    let portal = portal_with(vec![unread(0)]);
    let (mut h, _) = Harness::new(&portal, OtherRoot).await;
    let notices = h.dom.in_scope(ScopeId::ROOT, consume_context::<Notices>);
    let handle = h
        .dom
        .in_scope(ScopeId::ROOT, consume_context::<SessionHandle>);
    portal.0.borrow_mut().inbox_answers = [
        Err(session::ApiError::Network("offline".into())),
        Ok(unread(1)),
    ]
    .into();
    let calls = h.inbox_calls();
    // Two notices before the first read is answered: the second asks for
    // one more read, which follows the failure
    h.dom.in_scope(ScopeId::ROOT, || {
        notices.inbox.notice_arrived(handle);
        notices.inbox.notice_arrived(handle);
    });
    let html = h.settle().await;
    assert_eq!(h.inbox_calls(), calls + 2);
    assert!(html.contains("Inbox · 1 unread"), "{html}");
}

/// The source gave up (a 401 once the session ended): the stream is
/// closed, the session asked about at once, and nothing alarming shown;
/// the stream opens again only after the wait, and then only for a
/// session that still has a poster
#[tokio::test]
async fn a_stream_that_ends_asks_the_session_and_waits() {
    let portal = portal_with(vec![unread(0)]);
    let (mut h, _) = Harness::new(&portal, OtherRoot).await;
    let asked = portal.0.borrow().status_calls;
    portal.stream().ended();
    let html = h.settle().await;
    assert_eq!(portal.streams(), (1, 0));
    assert_eq!(portal.0.borrow().status_calls, asked + 1);
    assert!(!html.contains("role=\"alert\""), "{html}");
    let wait = portal
        .0
        .borrow()
        .waits
        .iter()
        .rposition(|(d, _)| *d == REOPEN_AFTER)
        .expect("a wait to open again");
    portal.fire(wait);
    h.settle().await;
    assert_eq!(portal.streams(), (2, 1));

    // The session ended meanwhile: the next end asks, and is told signed
    // out; the stream is not opened again
    portal.0.borrow_mut().session =
        Some(Err(session::ApiError::SignedOut("signed out".into())));
    portal.stream().ended();
    let html = h.settle().await;
    assert!(!html.contains("<p>Inbox"), "signed out: {html}");
    let wait = portal
        .0
        .borrow()
        .waits
        .iter()
        .rposition(|(d, tx)| *d == REOPEN_AFTER * 2 && tx.is_some())
        .expect("a longer wait");
    portal.fire(wait);
    h.settle().await;
    assert_eq!(portal.streams(), (2, 0));
}

/// Signing out, or the window closing, closes the stream and takes the
/// toasts (they name senders) away
#[tokio::test]
async fn leaving_the_session_closes_the_stream_and_clears_toasts() {
    let portal = portal_with(vec![unread(0)]);
    let (mut h, _) = Harness::new(&portal, OtherRoot).await;
    let html = h.send(dm(1, "ada")).await;
    assert!(html.contains("New message from ada"), "{html}");
    portal
        .0
        .borrow_mut()
        .status_answers
        .push_back(Err(crate::ui::test_portal::check_needed()));
    let handle = h
        .dom
        .in_scope(ScopeId::ROOT, consume_context::<SessionHandle>);
    h.dom.in_scope(ScopeId::ROOT, || handle.check_now());
    let html = h.settle().await;
    assert!(!html.contains("New message from ada"), "{html}");
    assert_eq!(portal.streams(), (1, 0));
}
