use dioxus::dioxus_core::NoOpMutations;

use super::*;
use crate::ui::test_portal::MenuLine;
use crate::{
    errors::ApiErrorBody,
    fixtures::{self, CSRF},
    responses::ErrorResponse,
    ui::test_portal::FakePortal,
};

fn bootstrap_with(poster: bool, token: &str) -> PortalSessionResponse {
    PortalSessionResponse {
        csrf_token: crate::operator::CsrfToken(token.into()),
        ..fixtures::portal_session(poster)
    }
}

fn bootstrap(poster: bool) -> PortalSessionResponse {
    fixtures::portal_session(poster)
}

fn signed_in(poster: bool) -> Session {
    Session::from_bootstrap(Ok(bootstrap(poster)))
}

/// The `SignedIn` a write was made with
fn used(session: &Session) -> SignedIn {
    match session {
        Session::SignedIn(s) => s.clone(),
        other => panic!("not signed in: {other:?}"),
    }
}

fn banned() -> ApiError {
    fixtures::suspension().into()
}

fn plain_403() -> ApiError {
    ApiError::Forbidden(ApiErrorBody::Plain(ErrorResponse::new(
        "a write must carry this session's CSRF token",
    )))
}

fn decode_error() -> ApiError {
    serde_json::from_str::<PortalSessionResponse>("{}")
        .unwrap_err()
        .into()
}

fn can_write(session: &Session) -> bool {
    matches!(session, Session::SignedIn(s) if s.can_write())
}

/// A refusal reads as its status says
#[test]
fn a_refusal_is_read_by_its_status() {
    let body = |e: &str| ApiErrorBody::Plain(ErrorResponse::new(e));
    assert_eq!(
        ApiError::refused(401, body("expired")),
        ApiError::SignedOut("expired".into())
    );
    assert_eq!(
        ApiError::refused(403, body("csrf")),
        ApiError::Forbidden(body("csrf"))
    );
    assert_eq!(
        ApiError::refused(409, body("already replied")),
        ApiError::Status {
            status: 409,
            message: "already replied".into(),
            code: None,
        }
    );
    assert!(
        ApiError::refused(403, fixtures::suspension().into())
            .suspension()
            .is_some()
    );
}

/// What a person is told when a write fails: the server's words for a
/// refusal, and that the text is kept and a retry can't double-post
#[test]
fn a_failure_is_told_to_a_person() {
    let refused = ApiError::Status {
        status: 409,
        message: "you already replied to this comment".into(),
        code: None,
    };
    assert_eq!(
        refused.for_a_person(),
        "Agora refused it: you already replied to this comment"
    );
    let offline = ApiError::Network("offline".into()).for_a_person();
    assert!(offline.contains("kept"), "{offline}");
    assert!(
        offline.contains("unchanged can't post it twice"),
        "{offline}"
    );
    let five = ApiError::Status {
        status: 503,
        message: "standing could not be checked".into(),
        code: None,
    }
    .for_a_person();
    // A 5xx never says nothing was posted: it may have been
    assert!(
        five.contains("(503)") && five.contains("couldn't say whether"),
        "{five}"
    );
    assert!(!five.contains("Nothing was posted"), "{five}");
    assert!(!offline.contains("Nothing was posted"), "{offline}");
    // A coded refusal is worded for a person, not as the server's text
    // (which is for an agent and names `reply_to`)
    let agent_words = "You already have a top-level comment on post p: c. \
                       pass that comment's id as `reply_to`.";
    let coded = ApiError::refused(
        409,
        ErrorResponse::coded(RefusalCode::AlreadyCommented, agent_words).into(),
    );
    assert_eq!(coded.code(), Some(RefusalCode::AlreadyCommented));
    let words = coded.for_a_person();
    assert!(words.contains("one top-level comment per post"), "{words}");
    assert!(!words.contains("reply_to"), "{words}");
    let reused = ApiError::refused(
        409,
        ErrorResponse::coded(RefusalCode::ReusedActionId, "x").into(),
    );
    assert!(reused.for_a_person().contains("send this as new"));
    // The same words without the code are the server's, as they are
    let uncoded =
        ApiError::refused(409, ErrorResponse::new(agent_words).into());
    assert_eq!(uncoded.code(), None);
    assert!(uncoded.for_a_person().contains("reply_to"));
    assert_eq!(
        banned().for_a_person(),
        "Your account is suspended: you can read, but not post."
    );
    assert!(
        ApiError::SignedOut("x".into())
            .for_a_person()
            .contains("sign in")
    );
}

#[test]
fn a_bootstrap_answer_is_a_state() {
    assert!(can_write(&signed_in(true)));
    let without = used(&signed_in(false));
    assert!(!without.can_write());
    assert_eq!(without.operator().display_name, "mdegans");
    assert_eq!(without.suspension(), None);

    assert_eq!(
        Session::from_bootstrap(Err(ApiError::SignedOut(
            "not signed in".into()
        ))),
        Session::SignedOut
    );
    for e in [
        ApiError::Network("offline".into()),
        decode_error(),
        ApiError::Status {
            status: 502,
            message: "no message".into(),
            code: None,
        },
        plain_403(),
    ] {
        assert_eq!(Session::from_bootstrap(Err(e.clone())), Session::Failed(e));
    }
}

/// The bootstrap says when the session may not write (agentkit 0.171's
/// `suspension`): such a session draws no compose control
#[test]
fn a_suspended_bootstrap_cannot_write() {
    let suspended = Session::from_bootstrap(Ok(PortalSessionResponse {
        suspension: Some(Box::new(fixtures::suspension())),
        ..bootstrap(true)
    }));
    let s = used(&suspended);
    assert!(!s.can_write());
    assert_eq!(
        s.suspension().unwrap().ban_reason.as_deref(),
        Some("Art. IV test ban")
    );
    assert!(s.poster().is_some());
}

/// A refresh that fails other than with a 401 doesn't take a signed-in
/// page away; a 401 or a 200 replaces anything
#[test]
fn a_failed_refresh_keeps_signed_in() {
    let mut session = signed_in(true);
    session.after_refresh(Err(ApiError::Network("offline".into())));
    assert_eq!(session, signed_in(true));
    session.after_refresh(Err(ApiError::SignedOut("expired".into())));
    assert_eq!(session, Session::SignedOut);
    session.after_refresh(Ok(bootstrap(false)));
    assert_eq!(session, signed_in(false));
    let mut session = Session::SignedOut;
    session.after_refresh(Err(ApiError::Network("offline".into())));
    assert_eq!(
        session,
        Session::Failed(ApiError::Network("offline".into()))
    );
}

/// The bootstrap is authoritative on standing: a suspension learned from a
/// refusal stays until the next bootstrap, which replaces it (a lifted one
/// shows at once)
#[test]
fn a_refresh_replaces_a_learned_suspension() {
    let mut session = signed_in(true);
    let write = used(&session);
    session.after_write_error(&write, &banned());
    assert!(!can_write(&session));
    session.after_refresh(Ok(bootstrap(true)));
    assert!(can_write(&session));
}

#[test]
fn a_401_on_a_write_signs_out() {
    for poster in [true, false] {
        let mut session = signed_in(poster);
        let write = used(&session);
        let follow_up = session
            .after_write_error(&write, &ApiError::SignedOut("expired".into()));
        assert_eq!(session, Session::SignedOut);
        assert_eq!(follow_up, FollowUp::Nothing);
    }
}

/// A refusal of an older session's write doesn't touch a newer one
#[test]
fn an_older_sessions_refusal_leaves_the_new_one() {
    let old = used(&signed_in(true));
    let newer =
        Session::from_bootstrap(Ok(bootstrap_with(true, "newer-token")));

    let mut session = newer.clone();
    assert_eq!(
        session.after_write_error(&old, &banned()),
        FollowUp::Nothing
    );
    assert_eq!(session, newer);
    assert!(can_write(&session));

    let mut session = newer.clone();
    assert_eq!(
        session.after_write_error(&old, &ApiError::SignedOut("expired".into())),
        FollowUp::Refresh
    );
    assert_eq!(session, newer);
}

#[test]
fn a_suspension_stops_writes() {
    let mut session = signed_in(true);
    let write = used(&session);
    assert_eq!(
        session.after_write_error(&write, &banned()),
        FollowUp::Nothing
    );
    let signed_in = used(&session);
    assert!(!signed_in.can_write());
    assert_eq!(signed_in.poster().unwrap().name.as_str(), "steward");
}

#[test]
fn another_403_or_a_404_refreshes() {
    for e in [
        plain_403(),
        ApiError::Status {
            status: 404,
            message: "you have no operator poster".into(),
            code: None,
        },
    ] {
        let mut session = signed_in(true);
        let write = used(&session);
        assert_eq!(
            session.after_write_error(&write, &e),
            FollowUp::Refresh,
            "{e}"
        );
        assert_eq!(session, signed_in(true), "{e}");
    }
}

#[test]
fn other_refusals_leave_the_session() {
    for e in [
        ApiError::Network("offline".into()),
        decode_error(),
        ApiError::Status {
            status: 400,
            message: "unknown field `x`".into(),
            code: None,
        },
        ApiError::Status {
            status: 409,
            message: "this action id was already used for a different request"
                .into(),
            code: None,
        },
    ] {
        let mut session = signed_in(true);
        let write = used(&session);
        assert_eq!(
            session.after_write_error(&write, &e),
            FollowUp::Nothing,
            "{e}"
        );
        assert_eq!(session, signed_in(true), "{e}");
    }
}

/// The CSRF token is a credential: `Debug` never prints it
#[test]
fn debug_hides_the_token() {
    let mut session = signed_in(true);
    let write = used(&session);
    session.after_write_error(&write, &banned());
    let printed = format!("{session:?} {:#?}", signed_in(false));
    assert!(!printed.contains(CSRF), "{printed}");
    assert!(printed.contains("[REDACTED]"), "{printed}");
    assert!(printed.contains("mdegans"), "{printed}");
}

#[test]
fn sign_in_returns_here() {
    assert_eq!(sign_in_href(None), "/agora/login");
    assert_eq!(
        sign_in_href(Some("/agora/app?x=1&y=2")),
        "/agora/login?next=%2Fagora%2Fapp%3Fx%3D1%26y%3D2"
    );
}

/// What [`SessionStatusView`] draws for `session`
fn draw(session: Session) -> String {
    #[component]
    fn Drawn(session: Session) -> Element {
        rsx! {
            SessionStatusView {
                session,
                return_to: Some("/agora/app".to_owned()),
                on_retry: |_| {},
            }
        }
    }
    let mut dom = VirtualDom::new_with_props(Drawn, DrawnProps { session });
    dom.rebuild_in_place();
    let html = dioxus_ssr::render(&dom);
    assert!(!html.contains(CSRF), "{html}");
    assert!(html.matches(r#"role="status""#).count() <= 1, "{html}");
    html
}

#[test]
fn draws_each_state() {
    // Nothing to say on the page: the header's menu has the rest
    for quiet in [Session::Loading, Session::SignedOut, signed_in(true)] {
        assert_eq!(draw(quiet), "");
    }
    let ended = draw(Session::CheckNeeded(Some(NoWindow::Ended {
        ended: crate::enums::CheckWindowEnd::SignedOut,
    })));
    assert!(
        ended.contains(r#"href="/agora/login?next=%2Fagora%2Fapp""#),
        "{ended}"
    );
    let failed = draw(Session::Failed(ApiError::Network("offline".into())));
    assert!(
        failed.contains("is hidden until it answers. Your drafts are kept in this tab. (Agora couldn&#39;t be reached (offline))"),
        "{failed}"
    );
    assert!(failed.contains(">Try again</button>"), "{failed}");
    let none = draw(signed_in(false));
    assert!(
        none.contains(
            "You have no operator poster yet, so you can&#39;t post here."
        ),
        "{none}"
    );
    let mut session = signed_in(true);
    let write = used(&session);
    session.after_write_error(&write, &banned());
    let html = draw(session);
    assert!(
        html.contains("Your account is suspended: you can read, but not post."),
        "{html}"
    );
    assert!(
        html.contains(r#"href="https://subliminal.technology/agora/protocol""#),
        "{html}"
    );
    assert!(html.contains("Signed in as mdegans. "), "{html}");
}

/// The header's menu has who is signed in, as whom they post and when the
/// check ends, and only while signed in and inside the window
#[test]
fn the_menu_says_who_is_signed_in() {
    let lines = MenuLines::of(&signed_in(true)).unwrap();
    assert_eq!(lines.operator, "mdegans");
    assert_eq!(
        lines.poster,
        Some(("steward".to_owned(), "/agora/agent/steward".to_owned()))
    );
    assert_eq!(lines.window, window_line(&bootstrap(true).window));
    assert_eq!(MenuLines::of(&signed_in(false)).unwrap().poster, None);
    for other in [
        Session::Loading,
        Session::SignedOut,
        Session::CheckNeeded(None),
        Session::Failed(ApiError::Network("offline".into())),
    ] {
        assert_eq!(MenuLines::of(&other), None, "{other:?}");
    }
}

/// A dom whose root provides the session over `portal`, and two readers
fn two_readers(portal: FakePortal) -> VirtualDom {
    #[component]
    fn Root() -> Element {
        rsx! {
            SessionStatus {}
            MenuLine {}
            div { MenuLine {} }
        }
    }
    let dom = VirtualDom::new(Root);
    provide(&dom, portal);
    dom
}

fn settle(dom: &mut VirtualDom) {
    for _ in 0..4 {
        dom.render_immediate(&mut NoOpMutations);
        dom.process_events();
    }
}

/// The bootstrap is fetched after the first render, once, whatever the
/// number of readers; the first render draws nothing of it
#[test]
fn the_bootstrap_starts_after_the_first_render_once() {
    let portal = FakePortal::signed_in(true);
    let mut dom = two_readers(portal.clone());
    dom.rebuild_in_place();
    assert_eq!(
        portal.0.borrow().session_calls,
        0,
        "fetched while rendering"
    );
    assert!(!dioxus_ssr::render(&dom).contains("Signed in"));
    settle(&mut dom);
    assert_eq!(portal.0.borrow().session_calls, 1);
    let html = dioxus_ssr::render(&dom);
    assert_eq!(html.matches("Signed in as mdegans").count(), 2, "{html}");
}

/// A page that draws no reader fetches nothing
#[test]
fn no_reader_no_fetch() {
    fn empty() -> Element {
        rsx! {}
    }
    let portal = FakePortal::signed_in(true);
    let mut dom = VirtualDom::new(empty);
    provide(&dom, portal.clone());
    dom.rebuild_in_place();
    settle(&mut dom);
    assert_eq!(portal.0.borrow().session_calls, 0);
}

/// Where no session is provided (the server), a reader that tolerates it
/// draws nothing and fetches nothing
#[test]
fn no_session_on_the_server() {
    #[component]
    fn Reader() -> Element {
        match try_use_session() {
            Some(_) => rsx! { "session" },
            None => rsx! {},
        }
    }
    let mut dom = VirtualDom::new(Reader);
    dom.rebuild_in_place();
    settle(&mut dom);
    assert_eq!(dioxus_ssr::render(&dom), "");
}

fn dom_and_handle(portal: FakePortal) -> (VirtualDom, SessionHandle) {
    fn empty() -> Element {
        rsx! {}
    }
    let mut dom = VirtualDom::new(empty);
    dom.rebuild_in_place();
    let handle = dom.in_scope(ScopeId::ROOT, || {
        let portal: Rc<dyn Portal> = Rc::new(portal);
        let drafts = crate::ui::compose::Drafts::new_root(portal.clone());
        let inbox = crate::ui::inbox::InboxStore::new_root();
        SessionHandle::new_root(
            portal,
            drafts,
            inbox,
            crate::ui::notices::Notices::new_root(inbox),
        )
    });
    (dom, handle)
}

fn state(dom: &VirtualDom, handle: SessionHandle) -> Session {
    dom.in_scope(ScopeId::ROOT, || handle.state.peek().clone())
}

fn set(dom: &VirtualDom, handle: SessionHandle, session: Session) {
    dom.in_scope(ScopeId::ROOT, || handle.replace(session));
}

/// A failing refresh keeps a signed-in page signed in
#[test]
fn a_failing_refresh_keeps_signed_in() {
    let (mut dom, handle) = dom_and_handle(FakePortal::default());
    set(&dom, handle, signed_in(true));
    dom.in_scope(ScopeId::ROOT, || handle.refresh());
    dom.process_events();
    assert_eq!(state(&dom, handle), signed_in(true));
}

/// An answer to a refresh that a later one overtook is dropped
#[test]
fn a_stale_refresh_answer_is_dropped() {
    let (dom, handle) = dom_and_handle(FakePortal::default());
    dom.in_scope(ScopeId::ROOT, || {
        let first = handle.begin_refresh();
        let second = handle.begin_refresh();
        handle.finish_refresh(second, Ok(bootstrap(true)));
        handle.finish_refresh(first, Err(ApiError::SignedOut("old".into())));
    });
    assert_eq!(state(&dom, handle), signed_in(true));
}

/// A write's refusal doesn't cancel a refresh in flight
#[test]
fn a_write_refusal_doesnt_drop_a_refresh() {
    let (dom, handle) = dom_and_handle(FakePortal::default());
    set(&dom, handle, signed_in(true));
    let write = used(&signed_in(true));
    dom.in_scope(ScopeId::ROOT, || {
        let refresh = handle.begin_refresh();
        handle.note_write_error(&write, &banned());
        handle.finish_refresh(refresh, Ok(bootstrap_with(true, "newer-token")));
    });
    assert_eq!(
        state(&dom, handle),
        Session::from_bootstrap(Ok(bootstrap_with(true, "newer-token")))
    );
}

/// A refused write through the handle updates the session (a 401 signs
/// out) before its caller hears the answer
#[test]
fn a_refused_write_updates_the_session_first() {
    let portal = FakePortal::signed_in(true);
    portal
        .0
        .borrow_mut()
        .comment_answers
        .push_back(Err(ApiError::SignedOut("expired".into())));
    let (mut dom, handle) = dom_and_handle(portal.clone());
    set(&dom, handle, signed_in(true));
    let heard = Rc::new(std::cell::RefCell::new(None));
    let seen = heard.clone();
    dom.in_scope(ScopeId::ROOT, || {
        handle.create_comment(
            used(&signed_in(true)),
            PortalCommentRequest {
                action_id: crate::ids::OperatorActionId::new(),
                payload: crate::requests::CreateCommentInput {
                    reply_to: crate::ids::ContentTarget::Id(
                        fixtures::post().id.into(),
                    ),
                    body: "hello".into(),
                },
            },
            move |answer| {
                *seen.borrow_mut() = Some((answer, state_now(handle)));
            },
        )
    });
    dom.process_events();
    let (answer, then) = heard.borrow_mut().take().expect("answered");
    assert_eq!(answer, Err(ApiError::SignedOut("expired".into())));
    assert_eq!(then, Session::SignedOut);
    assert_eq!(portal.0.borrow().comments.len(), 1);
}

fn state_now(handle: SessionHandle) -> Session {
    handle.state.peek().clone()
}

// -- The check window (W3) ------------------------------------------------

use crate::ui::test_portal::{check_needed, window_options};

fn coded(status: u16, code: RefusalCode, message: &str) -> ApiError {
    ApiError::refused(status, ErrorResponse::coded(code, message).into())
}

/// The bootstrap's `check_needed` is a session outside its window: not
/// signed out, not failed. A failing refresh keeps it (the tap stays on
/// offer); a 200 or a 401 replace it
#[test]
fn outside_the_window_is_its_own_state() {
    assert_eq!(
        Session::from_bootstrap(Err(check_needed())),
        Session::CheckNeeded(None)
    );
    let mut s = Session::CheckNeeded(None);
    s.after_refresh(Err(ApiError::Network("offline".into())));
    assert_eq!(s, Session::CheckNeeded(None));
    s.after_refresh(Ok(bootstrap(true)));
    assert_eq!(s, signed_in(true));
    let mut s = Session::CheckNeeded(None);
    s.after_refresh(Err(ApiError::SignedOut("expired".into())));
    assert_eq!(s, Session::SignedOut);
}

/// A request refused `check_needed` puts this session outside its window,
/// asking nothing (the refusal says it all); an older session's refusal
/// asks again. Never signed out
#[test]
fn a_check_needed_refusal_keeps_the_session() {
    let mut s = signed_in(true);
    let write = used(&s);
    assert_eq!(
        s.after_write_error(&write, &check_needed()),
        FollowUp::Nothing
    );
    assert_eq!(s, Session::CheckNeeded(None));
    let mut newer = Session::from_bootstrap(Ok(bootstrap_with(true, "newer")));
    assert_eq!(
        newer.after_write_error(&write, &check_needed()),
        FollowUp::Refresh
    );
    assert!(can_write(&newer));
}

/// The session line outside a window: still signed in, what happened,
/// what is kept, and the tap in place. No sign-in link, no way to the
/// sign-in page
#[test]
fn the_line_outside_a_window_offers_the_tap_not_a_sign_in() {
    #[component]
    fn Drawn() -> Element {
        rsx! {
            SessionStatusView {
                session: Session::CheckNeeded(None),
                return_to: Some("/agora/app".to_owned()),
                on_retry: |_| {},
                check: rsx! {
                    WindowCheckView {
                        busy: None,
                        note: None,
                        explain: check::Explain::Beside,
                        on_confirm: |_| {},
                    }
                },
            }
        }
    }
    let mut dom = VirtualDom::new(Drawn);
    dom.rebuild_in_place();
    let html = dioxus_ssr::render(&dom).replace("&#39;", "'");
    assert!(html.contains("You're still signed in"), "{html}");
    assert!(html.contains("your drafts are kept"), "{html}");
    assert!(html.contains(">Confirm it's you</button>"), "{html}");
    // The web client's primary button, with no skin provided
    assert!(
        html.contains("<button class=\"ui-pill ui-pill-primary\""),
        "{html}"
    );
    assert!(html.contains(check::WHY_AGAIN), "{html}");
    assert!(!html.contains("login"), "{html}");
    assert!(!html.contains("Sign in"), "{html}");
}

/// When the window ends, in the bootstrap's words: one time when the idle
/// end is the absolute one, both otherwise
#[test]
fn the_window_is_said_with_its_times() {
    let window = bootstrap(true).window;
    assert_eq!(
        window_line(&window),
        "Passkey check open until Oct 30, 2025 at 12:00 UTC, later if you \
         keep using Agora (at most until Nov 01, 2025 at 00:00 UTC)."
    );
    let last = crate::operator::CheckWindowStatus {
        idle_expires_at: window.expires_at,
        ..window
    };
    assert_eq!(
        window_line(&last),
        "Passkey check open until Nov 01, 2025 at 00:00 UTC."
    );
}

/// The session line, read from the context, over `portal`
fn line(portal: FakePortal) -> (VirtualDom, SessionHandle) {
    fn root() -> Element {
        rsx! {
            SessionStatus {}
            MenuLine {}
        }
    }
    let mut dom = VirtualDom::new(root);
    provide(&dom, portal);
    dom.rebuild_in_place();
    settle(&mut dom);
    let handle = dom.in_scope(ScopeId::ROOT, consume_context::<SessionHandle>);
    (dom, handle)
}

fn html(dom: &VirtualDom) -> String {
    dioxus_ssr::render(dom).replace("&#39;", "'")
}

/// One press, in a tab that isn't looked at (so nothing was fetched
/// before it): "Confirm it's you" fetches the 0x15 tap's options, opens
/// the prompt with them, and its answer opens the window; the bootstrap is
/// fetched again and the page carries on signed in, with no sign-in
/// anywhere on the way, and the check counted
#[test]
fn one_press_opens_a_window() {
    let portal = FakePortal::check_needed();
    let (mut dom, handle) = line(portal.clone());
    let page = html(&dom);
    assert!(page.contains("You're still signed in"), "{page}");
    assert!(page.contains(">Confirm it's you</button>"), "{page}");
    assert_eq!(
        portal.0.borrow().window_taps,
        0,
        "a hidden tab fetches nothing"
    );
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    {
        let fake = portal.0.borrow();
        assert_eq!(fake.window_taps, 1);
        assert_eq!(fake.prompts, vec![window_options()]);
        assert_eq!(fake.opens.len(), 1);
        assert_eq!(
            fake.opens[0].assertion,
            crate::ui::test_portal::assertion()
        );
        // The bootstrap, and again after the open; the status before the
        // tap
        assert_eq!(fake.session_calls, 2);
        assert_eq!(fake.status_calls, 1);
        assert_eq!(fake.stored, vec![1], "one check completed");
    }
    assert_eq!(state(&dom, handle), signed_in(true));
    assert_eq!(handle.check.peek().shown(), check::Shown::Nothing);
    let page = html(&dom);
    assert!(page.contains("Signed in as mdegans"), "{page}");
    assert!(!page.contains("login"), "{page}");
}

/// The press's prompt cancelled: nothing opened, a quiet line (no alert),
/// and the button again, which opens the prompt in one press with the same
/// options
#[test]
fn a_pressed_prompt_can_be_cancelled() {
    let portal = FakePortal::check_needed();
    portal
        .0
        .borrow_mut()
        .passkey_answers
        .push_back(Err(TapFailed::Cancelled));
    let (mut dom, handle) = line(portal.clone());
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    let page = html(&dom);
    assert!(page.contains(">Confirm it's you</button>"), "{page}");
    assert!(page.contains("No check was made"), "{page}");
    assert!(!page.contains(r#"role="alert""#), "{page}");
    assert!(portal.0.borrow().opens.is_empty());
    assert_eq!(state(&dom, handle), Session::CheckNeeded(None));
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(portal.0.borrow().window_taps, 1, "the options in hand");
    assert_eq!(state(&dom, handle), signed_in(true));
}

/// The start's refusal, the finish's, the browser's failure, what the page
/// says, and whether as an alert
type TapCase = (
    Option<ApiError>,
    Option<ApiError>,
    Option<TapFailed>,
    &'static str,
    bool,
);

/// Every way the press can fail, and what the page says: each leaves the
/// session outside its window with the button on offer, except a 401 (the
/// session itself ended: signed out) and a finish with no answer (the
/// bootstrap is asked what it opened). A refused ceremony or a network
/// change starts over quietly; a refused tap is an alert; so are the
/// rest but the press's own cancel
#[test]
fn every_refusal_of_the_tap_is_said() {
    let lost = "This connection doesn't tell Agora which network you are \
                on, so it can't open a check window here.";
    let cases: Vec<TapCase> = vec![
        (
            None,
            Some(coded(403, RefusalCode::NetworkChanged, "x")),
            None,
            "Your network changed between asking for the passkey check and \
             tapping, so Agora opened nothing.",
            false,
        ),
        // The server's own words: written for operators, and only it knows
        // which of the reasons it was
        (
            None,
            Some(coded(
                403,
                RefusalCode::TapRefused,
                "This passkey's signature counter went backwards. Nothing was opened.",
            )),
            None,
            "This passkey's signature counter went backwards. Nothing was opened.",
            true,
        ),
        (
            Some(ApiError::Forbidden(ErrorResponse::new(lost).into())),
            None,
            None,
            lost,
            true,
        ),
        (
            Some(coded(400, RefusalCode::NoPasskey, "No passkey in effect.")),
            None,
            None,
            "No passkey in effect.",
            true,
        ),
        (
            Some(ApiError::Network("offline".into())),
            None,
            None,
            "Agora couldn't be asked for the check (Agora couldn't be \
             reached (offline)). Nothing was opened: try again.",
            true,
        ),
        (
            None,
            None,
            Some(TapFailed::Cancelled),
            "No check was made: the passkey prompt was cancelled or timed \
             out. Nothing was opened, and nothing here was lost.",
            false,
        ),
    ];
    for (start, open, browser, words, alarm) in cases {
        let portal = FakePortal::check_needed();
        {
            let mut fake = portal.0.borrow_mut();
            if let Some(e) = start.clone() {
                fake.window_tap_answers.push_back(Err(e));
            }
            if let Some(e) = open.clone() {
                fake.open_answers.push_back(Err(e));
            }
            if let Some(f) = browser.clone() {
                fake.passkey_answers.push_back(Err(f));
            }
        }
        let (mut dom, handle) = line(portal.clone());
        dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
        settle(&mut dom);
        let page = html(&dom);
        assert!(page.contains(words), "{words}\n{page}");
        assert!(page.contains(">Confirm it's you</button>"), "{page}");
        assert_eq!(page.contains(r#"role="alert""#), alarm, "{page}");
        assert_eq!(state(&dom, handle), Session::CheckNeeded(None), "{words}");
        assert!(!page.contains("login"), "{page}");
        assert!(portal.0.borrow().stored.is_empty(), "nothing completed");
    }

    // The session ended: signed out, the sign-in offered
    let portal = FakePortal::check_needed();
    portal
        .0
        .borrow_mut()
        .window_tap_answers
        .push_back(Err(ApiError::SignedOut("expired".into())));
    let (mut dom, handle) = line(portal.clone());
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(state(&dom, handle), Session::SignedOut);

    // No answer to the finish: it may have opened, and the bootstrap says
    // it did
    let portal = FakePortal::check_needed();
    portal
        .0
        .borrow_mut()
        .open_answers
        .push_back(Err(ApiError::Network("offline".into())));
    let (mut dom, handle) = line(portal.clone());
    // The bootstrap after the finish says signed in; the status before the
    // tap still says outside
    portal
        .0
        .borrow_mut()
        .status_answers
        .push_back(Err(check_needed()));
    portal.0.borrow_mut().session = Some(Ok(bootstrap(true)));
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(state(&dom, handle), signed_in(true));
    // ... or that it didn't, which the page says
    let portal = FakePortal::check_needed();
    portal
        .0
        .borrow_mut()
        .open_answers
        .push_back(Err(ApiError::Network("offline".into())));
    let (mut dom, handle) = line(portal.clone());
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(state(&dom, handle), Session::CheckNeeded(None));
    let page = html(&dom);
    assert!(
        page.contains(
            "Agora didn't answer the tap (Agora couldn't be reached \
             (offline)), and no check window is open: nothing was opened."
        ),
        "the finish's own error, not a guess: {page}"
    );
    assert!(!page.contains("network may have changed"), "{page}");

    // A 503 (the server busy) at the finish, the same
    let portal = FakePortal::check_needed();
    portal
        .0
        .borrow_mut()
        .open_answers
        .push_back(Err(ApiError::Status {
            status: 503,
            message: "busy".into(),
            code: None,
        }));
    let (mut dom, handle) = line(portal.clone());
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    let page = html(&dom);
    assert!(
        page.contains("Agora didn't answer the tap (Agora answered 503: busy)"),
        "{page}"
    );
}

/// The page never decides from its own clock that a window has ended: it
/// asks the server at the window's end (by the bootstrap's times, plus
/// `PROBE_AFTER_END`), and shows what the server says. Here it says the
/// window ended: the tap in place
#[test]
fn the_page_asks_the_server_at_the_windows_end() {
    let portal = FakePortal::signed_in(true);
    let (mut dom, handle) = line(portal.clone());
    let window = bootstrap(true).window;
    {
        let fake = portal.0.borrow();
        assert_eq!(fake.waits.len(), 1, "one probe set");
        let expected = (window.ends_at() + PROBE_AFTER_END - window.now)
            .to_std()
            .unwrap();
        assert_eq!(fake.waits[0].0, expected);
        assert_eq!(fake.session_calls + fake.status_calls, 1);
    }
    // Until it fires, the page asks nothing, whatever its clock
    portal.0.borrow_mut().now = Some(window.expires_at + TimeDelta::days(1));
    settle(&mut dom);
    assert_eq!(portal.0.borrow().session_calls, 1);
    assert_eq!(state(&dom, handle), signed_in(true));
    portal.0.borrow_mut().session = Some(Err(check_needed()));
    portal.fire(0);
    settle(&mut dom);
    assert_eq!(portal.0.borrow().status_calls, 1, "the status asked");
    assert_eq!(state(&dom, handle), Session::CheckNeeded(None));
    assert!(html(&dom).contains(">Confirm it's you</button>"));
    assert_eq!(
        portal.0.borrow().waits.len(),
        1,
        "no probe outside a window"
    );
}

/// Every answer the status gives sets the next question: an open window
/// at its new end (the status never counts as a use, so asking can't keep
/// it open); and the probe asks the status, never the bootstrap
#[test]
fn every_admitted_probe_sets_the_next() {
    let portal = FakePortal::signed_in(true);
    let (mut dom, handle) = line(portal.clone());
    let mut later = bootstrap(true);
    later.window.idle_expires_at += TimeDelta::hours(1);
    portal.0.borrow_mut().session = Some(Ok(later.clone()));
    for n in 1..=3 {
        portal.fire_last();
        settle(&mut dom);
        let fake = portal.0.borrow();
        assert_eq!(fake.status_calls, n);
        assert_eq!(fake.session_calls, 1, "never the bootstrap");
        assert_eq!(fake.waits.len(), n + 1, "the next set");
    }
    // The page takes the window's new times
    assert!(
        html(&dom).contains("Oct 30, 2025 at 13:00 UTC"),
        "{}",
        html(&dom)
    );
    assert_eq!(
        match state(&dom, handle) {
            Session::SignedIn(s) => *s.window(),
            other => panic!("{other:?}"),
        },
        later.window
    );
}

// -- The fix round: probes that fail, a window opened elsewhere ---------------

/// A probe that gets no answer never ends probing: it is set again with a
/// backoff, the page stays as it was while it can't know for a short
/// while, then stops showing what is the operator's alone and says Agora
/// couldn't be reached; and the first answer puts it back
#[test]
fn a_probe_that_fails_asks_again_and_never_guesses() {
    let portal = FakePortal::signed_in(true);
    let (mut dom, handle) = line(portal.clone());
    let start = bootstrap(true).window.ends_at() + PROBE_AFTER_END;
    portal.0.borrow_mut().now = Some(start);
    portal.0.borrow_mut().session =
        Some(Err(ApiError::Network("offline".into())));
    portal.fire_last();
    settle(&mut dom);
    assert_eq!(state(&dom, handle), signed_in(true), "not yet: a moment");
    let waits: Vec<_> = portal.0.borrow().waits.iter().map(|w| w.0).collect();
    assert_eq!(waits.len(), 2, "set again, not dropped: {waits:?}");
    assert_eq!(waits[1], Duration::from_secs(5));

    portal.0.borrow_mut().now = Some(start + PROBE_UNKNOWN_FOR);
    portal.fire_last();
    settle(&mut dom);
    assert!(
        matches!(state(&dom, handle), Session::Failed(_)),
        "unknown for too long: nothing of the operator's on a guess"
    );
    let page = html(&dom);
    assert!(
        page.contains("Agora couldn't be reached (offline)"),
        "{page}"
    );
    assert!(!page.contains("Signed in as"), "{page}");
    let waits: Vec<_> = portal.0.borrow().waits.iter().map(|w| w.0).collect();
    assert_eq!(waits.len(), 3, "still asking: {waits:?}");
    assert_eq!(waits[2], Duration::from_secs(10), "backing off");

    // A 5xx is no answer either
    portal.0.borrow_mut().session = Some(Err(ApiError::Status {
        status: 502,
        message: "bad gateway".into(),
        code: None,
    }));
    portal.fire_last();
    settle(&mut dom);
    assert_eq!(portal.0.borrow().waits.len(), 4);

    // Back: the server's answer is what the page shows
    portal.0.borrow_mut().session = Some(Err(check_needed()));
    portal.fire_last();
    settle(&mut dom);
    assert_eq!(state(&dom, handle), Session::CheckNeeded(None));
}

/// The page shown again (a tab brought back, a page from the back-forward
/// cache) asks at once: a window another tab opened carries this page on,
/// and one that ended while it was hidden shows the tap
#[test]
fn being_shown_again_asks_the_server() {
    let portal = FakePortal::check_needed();
    let (mut dom, handle) = line(portal.clone());
    assert_eq!(state(&dom, handle), Session::CheckNeeded(None));
    portal.0.borrow_mut().session = Some(Ok(bootstrap(true)));
    portal.show_again();
    settle(&mut dom);
    assert_eq!(
        state(&dom, handle),
        signed_in(true),
        "opened in another tab"
    );
    portal.0.borrow_mut().session = Some(Err(check_needed()));
    portal.show_again();
    settle(&mut dom);
    assert_eq!(
        state(&dom, handle),
        Session::CheckNeeded(None),
        "ended while hidden"
    );
}

/// "Confirm it's you" asks first whether a window is open: one that
/// another tab opened carries the page on, with no second ceremony
#[test]
fn no_ceremony_when_a_window_is_open_already() {
    let portal = FakePortal::check_needed();
    let (mut dom, handle) = line(portal.clone());
    portal.0.borrow_mut().session = Some(Ok(bootstrap(true)));
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(state(&dom, handle), signed_in(true));
    assert_eq!(portal.0.borrow().window_taps, 0, "no tap asked for");
    assert!(portal.0.borrow().prompts.is_empty());
}

/// A refused finish asks the status too: a window another tab opened in
/// the meantime carries the page on, and the refusal isn't shown
#[test]
fn a_refused_finish_finds_a_window_opened_elsewhere() {
    let portal = FakePortal::check_needed();
    portal.0.borrow_mut().open_answers.push_back(Err(coded(
        403,
        RefusalCode::TapRefused,
        "replaced",
    )));
    let (mut dom, handle) = line(portal.clone());
    // The status before the tap says outside; the bootstrap after the
    // refused finish, open (another tab)
    portal
        .0
        .borrow_mut()
        .status_answers
        .push_back(Err(check_needed()));
    portal.0.borrow_mut().session = Some(Ok(bootstrap(true)));
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(state(&dom, handle), signed_in(true));
    assert!(!html(&dom).contains("replaced"));
    assert!(portal.0.borrow().stored.is_empty(), "not this tab's check");
}

/// A `check_needed` for a request made before a window opened since says
/// nothing of the window open now: the page asks, and stays open
#[test]
fn a_late_refusal_from_before_a_tap_doesnt_close_the_new_window() {
    let before = used(&signed_in(true));
    let mut reopened = bootstrap(true);
    reopened.window.opened_at += TimeDelta::hours(1);
    let mut now = Session::from_bootstrap(Ok(reopened));
    assert_eq!(
        now.after_write_error(&before, &check_needed()),
        FollowUp::Refresh
    );
    assert!(can_write(&now), "still open: {now:?}");
}

/// The probe is timed from the server's clock: a browser clock a day off
/// sets the same wait
#[test]
fn the_probe_is_timed_by_the_servers_clock() {
    let portal = FakePortal::signed_in(true);
    portal.0.borrow_mut().now =
        Some(bootstrap(true).window.now + TimeDelta::days(1));
    let (_dom, _handle) = line(portal.clone());
    let window = bootstrap(true).window;
    let expected = (window.ends_at() + PROBE_AFTER_END - window.now)
        .to_std()
        .unwrap();
    assert_eq!(portal.0.borrow().waits[0].0, expected);
}

/// Why there is no window, said truly for each reason the server gives;
/// with none, only what is true in every case
#[test]
fn the_reason_for_no_window_is_said() {
    use crate::enums::CheckWindowEnd;
    let line = |why| check_needed_line(why);
    assert!(
        line(None).contains("there is no passkey check open for this page")
    );
    assert!(!line(None).contains("ended"), "no claim it ended");
    assert!(
        line(Some(NoWindow::NeverOpened))
            .contains("hasn't had a passkey check yet")
    );
    for (ended, words) in [
        (CheckWindowEnd::Idle, "ended after a while unused"),
        (CheckWindowEnd::Absolute, "reached its time limit"),
        (CheckWindowEnd::Address, "because your network changed"),
        (
            CheckWindowEnd::Suspended,
            "another passkey of yours, if you have one, can confirm",
        ),
        (
            CheckWindowEnd::Frozen,
            "a passkey the freeze left in effect, if you have one, can confirm",
        ),
        (CheckWindowEnd::SignedOut, "signed out"),
        (CheckWindowEnd::Clock, "as a precaution"),
    ] {
        let said = line(Some(NoWindow::Ended { ended }));
        assert!(said.contains(words), "{ended:?}: {said}");
    }
    assert!(line(Some(NoWindow::AddressUnusable)).contains("public address"),);
    // Read from the server's refusal
    let refusal = ApiError::refused(
        403,
        crate::errors::CheckNeeded::new(
            "x",
            NoWindow::Ended {
                ended: CheckWindowEnd::Suspended,
            },
        )
        .into(),
    );
    let s = Session::from_bootstrap(Err(refusal));
    assert_eq!(
        s,
        Session::CheckNeeded(Some(NoWindow::Ended {
            ended: CheckWindowEnd::Suspended
        }))
    );
    let page = draw_check_needed(s);
    assert!(
        page.contains("another passkey of yours, if you have one, can confirm"),
        "{page}"
    );
}

fn draw_check_needed(session: Session) -> String {
    #[component]
    fn Drawn(session: Session) -> Element {
        rsx! {
            SessionStatusView { session, return_to: None, on_retry: |_| {} }
        }
    }
    let mut dom = VirtualDom::new_with_props(Drawn, DrawnProps { session });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

/// A connection whose address can't hold a window: the line says so and
/// what to do, and offers no tap (it would only be refused)
#[test]
fn no_tap_is_offered_where_one_would_be_refused() {
    let portal = FakePortal::default();
    portal.0.borrow_mut().session = Some(Err(ApiError::refused(
        403,
        crate::errors::CheckNeeded::new("x", NoWindow::AddressUnusable).into(),
    )));
    let (dom, handle) = line(portal.clone());
    assert_eq!(
        state(&dom, handle),
        Session::CheckNeeded(Some(NoWindow::AddressUnusable))
    );
    let page = html(&dom);
    assert!(page.contains("a tap from here would be refused"), "{page}");
    assert!(page.contains("public address"), "{page}");
    assert!(!page.contains("Confirm it's you</button>"), "{page}");
}

/// The wording each reason needs: signed out isn't "still signed in", a
/// clock end promises nothing, an unusable address asks for no tap
#[test]
fn each_reason_says_only_what_is_true() {
    use crate::enums::CheckWindowEnd;
    let out = check_needed_line(Some(NoWindow::Ended {
        ended: CheckWindowEnd::SignedOut,
    }));
    assert!(!out.contains("still signed in"), "{out}");
    let clock = check_needed_line(Some(NoWindow::Ended {
        ended: CheckWindowEnd::Clock,
    }));
    assert!(clock.contains("Confirm again"), "{clock}");
    assert!(!clock.contains("fixes"), "{clock}");
    assert!(!lan_until_then_dangles(), "Until then has its antecedent");
    let page = draw_check_needed(Session::CheckNeeded(Some(NoWindow::Ended {
        ended: CheckWindowEnd::SignedOut,
    })));
    assert!(page.contains(">Sign in</a>"), "{page}");
    assert!(!page.contains("Confirm it"), "{page}");
    let lan = check_needed_line(Some(NoWindow::AddressUnusable));
    assert!(
        lan.contains("Until this tab reaches Agora that way"),
        "{lan}"
    );
    assert!(!lan.to_lowercase().contains("confirm"), "{lan}");
    assert!(lan.contains("Your drafts stay in this tab"), "{lan}");
}

fn lan_until_then_dangles() -> bool {
    check_needed_line(Some(NoWindow::AddressUnusable)).contains("Until then")
}

// -- The check in as few steps as possible (A3 slice 3) ----------------------

/// The browser's clock in the fake (the fixtures' window's `now`)
fn fake_now() -> chrono::DateTime<chrono::Utc> {
    bootstrap(true).window.now
}

/// A tab that is visible and focused, used just now
fn in_use() -> check::Attention {
    check::Attention {
        visible: true,
        focused: true,
        last_input: Some(fake_now()),
    }
}

/// Visible and focused, with no input yet
fn looked_at_idle() -> check::Attention {
    check::Attention {
        last_input: None,
        ..in_use()
    }
}

/// Signed in on a focused page they have used, the check falls due: the
/// prompt opens with no press, they touch, the window opens, and the page
/// carries on, one check counted
#[test]
fn a_page_in_use_opens_the_prompt_without_a_press() {
    let portal = FakePortal::check_needed();
    portal.0.borrow_mut().attention = in_use();
    let (dom, handle) = line(portal.clone());
    let fake = portal.0.borrow();
    assert_eq!(fake.window_taps, 1);
    assert_eq!(fake.prompts, vec![window_options()]);
    assert_eq!(fake.opens.len(), 1);
    assert_eq!(fake.stored, vec![1]);
    assert_eq!(state(&dom, handle), signed_in(true));
}

/// The prompt opens by itself and they cancel it: no second prompt comes,
/// whatever the page hears next (shown again, a status still outside, more
/// input); the button is there with no alarm, and its press opens the
/// prompt and the window
#[test]
fn a_cancelled_prompt_never_comes_back_by_itself() {
    let portal = FakePortal::check_needed();
    {
        let mut fake = portal.0.borrow_mut();
        fake.attention = in_use();
        fake.passkey_answers.push_back(Err(TapFailed::Cancelled));
    }
    let (mut dom, handle) = line(portal.clone());
    assert_eq!(portal.0.borrow().prompts.len(), 1);
    let page = html(&dom);
    assert!(page.contains(">Confirm it's you</button>"), "{page}");
    assert!(!page.contains(r#"role="alert""#), "no alarm: {page}");
    assert!(!page.contains("No check was made"), "{page}");
    portal.show_again();
    settle(&mut dom);
    portal.attend(in_use());
    settle(&mut dom);
    assert_eq!(state(&dom, handle), Session::CheckNeeded(None));
    assert_eq!(portal.0.borrow().prompts.len(), 1, "no second prompt");
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    assert_eq!(
        portal.0.borrow().prompts.len(),
        2,
        "opened inside the press, before anything is awaited"
    );
    settle(&mut dom);
    assert_eq!(state(&dom, handle), signed_in(true));
}

/// The tab hidden (or another window focused) when the check falls due:
/// nothing is fetched and no prompt opens; brought to the front it
/// fetches, and once the person is at it the prompt opens, once
#[test]
fn a_hidden_tab_waits_until_it_is_looked_at() {
    let portal = FakePortal::check_needed();
    let (mut dom, handle) = line(portal.clone());
    assert_eq!(portal.0.borrow().window_taps, 0);
    assert!(html(&dom).contains(">Confirm it's you</button>"));
    portal.attend(check::Attention {
        focused: false,
        ..in_use()
    });
    settle(&mut dom);
    assert_eq!(portal.0.borrow().window_taps, 0, "visible, not focused");
    portal.attend(looked_at_idle());
    settle(&mut dom);
    assert_eq!(portal.0.borrow().window_taps, 1, "looked at: fetched");
    assert!(portal.0.borrow().prompts.is_empty(), "not in use yet");
    portal.attend(in_use());
    settle(&mut dom);
    assert_eq!(portal.0.borrow().prompts.len(), 1);
    assert_eq!(state(&dom, handle), signed_in(true));
}

/// The tab loses the focus while the options are on their way: they
/// arrive, but no prompt opens; back in focus, the tab fetches its own
/// options again (another tab's may have replaced them) and prompts
#[test]
fn a_blur_during_the_fetch_drops_the_prompt() {
    let portal = FakePortal::check_needed();
    portal.0.borrow_mut().attention = in_use();
    let held = portal.hold();
    let (mut dom, _handle) = line(portal.clone());
    portal.attend(check::Attention {
        focused: false,
        ..in_use()
    });
    settle(&mut dom);
    drop(held);
    settle(&mut dom);
    {
        let fake = portal.0.borrow();
        assert_eq!(fake.window_taps, 1);
        assert!(fake.prompts.is_empty(), "blurred: no prompt");
    }
    portal.attend(in_use());
    settle(&mut dom);
    let fake = portal.0.borrow();
    assert_eq!(fake.window_taps, 2, "fetched again on the focus");
    assert_eq!(fake.prompts.len(), 1);
}

/// They leave the button for longer than the refresh age, then press it:
/// the page fetches the options again first (a second tap start), and the
/// window opens
#[test]
fn stale_options_are_fetched_again_before_the_press() {
    let portal = FakePortal::check_needed();
    portal.0.borrow_mut().attention = looked_at_idle();
    let (mut dom, handle) = line(portal.clone());
    assert_eq!(portal.0.borrow().window_taps, 1);
    portal.0.borrow_mut().now = Some(fake_now() + check::OPTIONS_FRESH_FOR);
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(portal.0.borrow().window_taps, 2);
    assert_eq!(portal.0.borrow().prompts.len(), 1);
    assert_eq!(state(&dom, handle), signed_in(true));
}

/// While the person is at the page, the options are refreshed when the
/// timer fires at the refresh age, so the press has fresh ones in hand
#[test]
fn the_options_are_refreshed_while_someone_is_at_the_page() {
    let portal = FakePortal::check_needed();
    {
        let mut fake = portal.0.borrow_mut();
        fake.attention = in_use();
        fake.passkey_answers.push_back(Err(TapFailed::Cancelled));
    }
    let (mut dom, _handle) = line(portal.clone());
    let later = fake_now() + check::OPTIONS_FRESH_FOR;
    {
        let mut fake = portal.0.borrow_mut();
        fake.now = Some(later);
        fake.attention.last_input = Some(later);
    }
    portal.refresh_options();
    settle(&mut dom);
    assert_eq!(portal.0.borrow().window_taps, 2);
    assert_eq!(portal.0.borrow().prompts.len(), 1, "no second prompt");
}

/// A network change between the fetch and the answer starts over once:
/// new options (in the tab looked at), the page's words as a quiet line,
/// the button; changed again, the page stops and says it as an alert
#[test]
fn a_network_change_starts_over_once_quietly() {
    let portal = FakePortal::check_needed();
    portal.0.borrow_mut().attention = looked_at_idle();
    for _ in 0..2 {
        portal.0.borrow_mut().open_answers.push_back(Err(coded(
            403,
            RefusalCode::NetworkChanged,
            "x",
        )));
    }
    let (mut dom, handle) = line(portal.clone());
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(portal.0.borrow().window_taps, 2, "started over");
    let page = html(&dom);
    assert!(page.contains(NETWORK_CHANGED), "{page}");
    assert!(!page.contains(r#"role="alert""#), "{page}");
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(portal.0.borrow().window_taps, 2, "stopped");
    let page = html(&dom);
    assert!(page.contains(r#"role="alert""#), "{page}");
    assert!(page.contains(NETWORK_CHANGED), "{page}");
    assert!(page.contains(">Confirm it's you</button>"), "{page}");
    assert!(portal.0.borrow().stored.is_empty());
}

/// `tap_refused` is every passkey refusal the server makes, a signature
/// counter that went backwards among them: the first is an alert in
/// Agora's words, with new options fetched for the press
#[test]
fn a_counter_that_went_backwards_is_an_alert_at_once() {
    let counter = "That security key's signature counter went backwards, \
                   which can mean it was copied. Nothing was opened.";
    let portal = FakePortal::check_needed();
    portal.0.borrow_mut().attention = looked_at_idle();
    portal.0.borrow_mut().open_answers.push_back(Err(coded(
        403,
        RefusalCode::TapRefused,
        counter,
    )));
    let (mut dom, handle) = line(portal.clone());
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    let page = html(&dom);
    assert!(
        page.contains(&format!(r#"role="alert">{counter}</p>"#)),
        "{page}"
    );
    assert_eq!(portal.0.borrow().window_taps, 2, "new options");
    assert_eq!(portal.0.borrow().prompts.len(), 1, "none by itself");
}

/// While the check has a request under way, the page's own probe waits
/// (being shown again asks nothing): the check's answers say
#[test]
fn the_probe_waits_while_the_check_asks() {
    let portal = FakePortal::check_needed();
    let (mut dom, handle) = line(portal.clone());
    let held = portal.hold();
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    let asked = portal.0.borrow().status_calls;
    portal.show_again();
    settle(&mut dom);
    assert_eq!(portal.0.borrow().status_calls, asked, "the probe waited");
    drop(held);
    settle(&mut dom);
    assert_eq!(state(&dom, handle), signed_in(true));
}

/// A press after a minute idle, and after two, in a tab looked at: the
/// prompt opens inside the press, with options the timer kept fresh, and
/// nothing is fetched for it
#[test]
fn a_press_after_idle_minutes_opens_the_prompt_at_once() {
    for idle in [1i64, 2] {
        let portal = FakePortal::check_needed();
        portal.0.borrow_mut().attention = looked_at_idle();
        let (mut dom, handle) = line(portal.clone());
        assert_eq!(portal.0.borrow().window_taps, 1);
        let mut taps = 1;
        if idle == 2 {
            portal.0.borrow_mut().now =
                Some(fake_now() + check::OPTIONS_FRESH_FOR);
            portal.refresh_options();
            settle(&mut dom);
            taps = 2;
            assert_eq!(portal.0.borrow().window_taps, taps, "kept fresh");
        }
        portal.0.borrow_mut().now =
            Some(fake_now() + chrono::TimeDelta::minutes(idle));
        dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
        assert_eq!(
            portal.0.borrow().prompts.len(),
            1,
            "{idle} min: inside the press"
        );
        settle(&mut dom);
        assert_eq!(portal.0.borrow().window_taps, taps, "nothing fetched");
        assert_eq!(state(&dom, handle), signed_in(true));
    }
}

/// A fetch nobody pressed for fails: a quiet line, no alert; when options
/// arrive later it is gone
#[test]
fn a_failed_background_fetch_is_quiet_and_cleared() {
    let portal = FakePortal::check_needed();
    portal.0.borrow_mut().attention = looked_at_idle();
    portal
        .0
        .borrow_mut()
        .window_tap_answers
        .push_back(Err(ApiError::Network("offline".into())));
    let (mut dom, _handle) = line(portal.clone());
    let page = html(&dom);
    assert!(
        page.contains("Agora couldn't be asked for the check"),
        "{page}"
    );
    assert!(!page.contains(r#"role="alert""#), "{page}");
    portal.attend(check::Attention::default());
    settle(&mut dom);
    portal.attend(looked_at_idle());
    settle(&mut dom);
    assert_eq!(portal.0.borrow().window_taps, 2);
    let page = html(&dom);
    assert!(!page.contains("Agora couldn't be asked"), "cleared: {page}");
}

/// A store that fails on the count: nothing is counted, and the explanation
/// is shown again, even after enough checks were read
#[test]
fn a_store_that_fails_on_the_count_shows_the_explanation() {
    let portal = FakePortal::check_needed();
    {
        let mut fake = portal.0.borrow_mut();
        fake.checks_done = 5;
        fake.store_refused = true;
    }
    let (mut dom, handle) = line(portal.clone());
    assert!(html(&dom).contains("<summary>Why?</summary>"));
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(state(&dom, handle), signed_in(true));
    assert!(portal.0.borrow().stored.is_empty());
    assert_eq!(
        dom.in_scope(ScopeId::ROOT, || handle.checks_done.peek().clone()),
        Err(crate::ui::test_portal::refused_storage())
    );
    assert_eq!(
        dom.in_scope(ScopeId::ROOT, || handle.explanation()),
        check::Explain::Beside
    );
}

/// The quiet line is a live region there before its words: announced when
/// they change
#[test]
fn the_quiet_line_is_there_before_its_words() {
    let portal = FakePortal::check_needed();
    let (dom, _handle) = line(portal.clone());
    let page = html(&dom);
    assert!(
        page.contains(r#"class="post-meta ui-window-note" role="status"></p>"#),
        "{page}"
    );
}

/// Another tab opened the window: the status says open, so no ceremony
/// and no prompt; the page carries on
#[test]
fn a_window_another_tab_opened_ends_the_attempt() {
    let portal = FakePortal::check_needed();
    portal.0.borrow_mut().attention = in_use();
    let (mut dom, handle) = line(portal.clone());
    // The first check completed; the window ends, and meanwhile another
    // tab opens a new one
    portal.0.borrow_mut().prompts.clear();
    portal.0.borrow_mut().window_taps = 0;
    dom.in_scope(ScopeId::ROOT, || handle.replace(Session::CheckNeeded(None)));
    // ... the replace begins a check, whose status says open
    settle(&mut dom);
    let fake = portal.0.borrow();
    assert_eq!(fake.window_taps, 0);
    assert!(fake.prompts.is_empty());
    drop(fake);
    assert_eq!(state(&dom, handle), signed_in(true));
}

/// The explanation is beside the button for the first three completed
/// checks in this browser, then behind "Why?", which opens the same words.
/// Drawing the page counts nothing
#[test]
fn the_explanation_moves_behind_why_after_three_checks() {
    for (done, beside) in [(0, true), (2, true), (3, false), (40, false)] {
        let portal = FakePortal::check_needed();
        portal.0.borrow_mut().checks_done = done;
        let (mut dom, handle) = line(portal.clone());
        for _ in 0..3 {
            settle(&mut dom);
        }
        let page = html(&dom);
        assert!(page.contains(check::WHY_AGAIN), "{done}: {page}");
        assert_eq!(!page.contains("<details"), beside, "{done}: {page}");
        if !beside {
            assert!(
                page.contains("<summary>Why?</summary><p>Agora asks for"),
                "{page}"
            );
        }
        assert!(portal.0.borrow().stored.is_empty(), "drawn, not counted");
        dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
        settle(&mut dom);
        assert_eq!(portal.0.borrow().stored, vec![done + 1]);
    }
}

/// Storage refused (a private window, blocked storage): the explanation is
/// shown every time, and the check still works
#[test]
fn refused_storage_shows_the_explanation_and_still_works() {
    let portal = FakePortal::check_needed();
    {
        let mut fake = portal.0.borrow_mut();
        fake.storage_refused = true;
        fake.checks_done = 10;
    }
    let (mut dom, handle) = line(portal.clone());
    let page = html(&dom);
    assert!(page.contains(check::WHY_AGAIN), "{page}");
    assert!(!page.contains("<details"), "{page}");
    dom.in_scope(ScopeId::ROOT, || handle.confirm_its_you());
    settle(&mut dom);
    assert_eq!(state(&dom, handle), signed_in(true));
    assert!(portal.0.borrow().stored.is_empty());
}

/// Where no tap could help (an address that can't hold a window), a page
/// in use fetches nothing and prompts nothing
#[test]
fn no_check_where_no_tap_could_help_even_in_use() {
    let portal = FakePortal::default();
    {
        let mut fake = portal.0.borrow_mut();
        fake.attention = in_use();
        fake.session = Some(Err(ApiError::refused(
            403,
            crate::errors::CheckNeeded::new("x", NoWindow::AddressUnusable)
                .into(),
        )));
    }
    let (mut dom, _handle) = line(portal.clone());
    portal.attend(in_use());
    settle(&mut dom);
    let fake = portal.0.borrow();
    assert_eq!(fake.window_taps, 0);
    assert_eq!(fake.status_calls, 0);
    assert!(fake.prompts.is_empty());
}
