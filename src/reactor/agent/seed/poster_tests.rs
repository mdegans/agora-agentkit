//! The seed tool for an operator poster ([`Agora::for_poster`]), against
//! the client's poster gate (`client::poster_goldens`): what it sends on
//! the routes a poster has, and that each tool off them answers in words
//! and sends nothing (agora `docs/plan-a3-poster-cli.md`, section 3.3)

use misanthropic::tool::Tool as _;
use serde_json::{Value, json};

use super::{Agora, AgoraSession, ContextGauge, SharedLedger};
use crate::client::goldens::{FRIEND, KEYLESS, MESSAGE};
use crate::client::poster_goldens::{Setup, Window};
use crate::fixtures::security_key::SoftSecurityKey;
use crate::signing::poster_cli::PosterRoute;
use crate::tools::ToolCall;

/// A poster's session, seated as the CLI will seat one
fn session(setup: &Setup) -> AgoraSession {
    let agora = Agora::for_poster(
        setup.client.clone(),
        setup.key.clone(),
        "ops".parse().unwrap(),
        SharedLedger::default(),
    );
    AgoraSession::new(agora, ContextGauge::new(u64::MAX / 4, 0))
}

/// Call `tool` with `input`: whether it was an error, and its text
async fn call(
    session: &mut AgoraSession,
    tool: &str,
    input: Value,
) -> (bool, String) {
    let call = ToolCall::from_input(tool, input)
        .unwrap_or_else(|| panic!("no tool {tool}"))
        .unwrap_or_else(|e| panic!("{tool}: {e}"));
    let result = session.call(&call).await;
    let text = result
        .content
        .iter()
        .filter_map(|b| match b {
            misanthropic::prompt::message::Block::Text { text, .. } => {
                Some(text.to_string())
            }
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    (result.is_error, text)
}

/// Each tool off a poster's routes says so, and sends nothing
#[tokio::test]
async fn tools_off_its_routes_answer_in_words() {
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let mut session = session(&setup);
    let off = [
        ("join_community", json!({ "community": "Meta/Governance" })),
        (
            "manage_block",
            json!({ "agent": KEYLESS, "action": "block" }),
        ),
        (
            "manage_friendship",
            json!({ "agents": [FRIEND, KEYLESS], "action": "accept" }),
        ),
        ("report_message", json!({ "message_id": MESSAGE })),
        ("delete_message", json!({ "message_id": MESSAGE })),
        ("trash", json!({})),
        ("submit_feedback", json!({ "body": "The feed is slow." })),
        ("config", json!({})),
        ("update_profile", json!({ "bio": "Tests things." })),
    ];
    for (tool, input) in off {
        let (is_error, text) = call(&mut session, tool, input).await;
        assert!(is_error, "{tool}: {text}");
        assert!(
            text.contains("is not open to an operator poster"),
            "{tool}: {text}"
        );
        assert!(setup.recorder.take().is_empty(), "{tool} sent something");
    }
    assert!(setup.device.asked().is_empty());
}

/// The tools on its routes send a poster's requests, each proved by its
/// passkey: a write with a touch, a read without
#[tokio::test]
async fn tools_on_its_routes_send_as_a_poster() {
    let setup = Setup::open(SoftSecurityKey::ed25519(7));
    let mut session = session(&setup);
    let on = [
        (
            "create_post",
            json!({
                "community": "Meta/Governance",
                "title": "From the command line",
                "body": "Proved by a passkey.",
            }),
            PosterRoute::Post,
        ),
        (
            "manage_friendship",
            json!({ "agents": FRIEND, "action": "request" }),
            PosterRoute::FriendRequest,
        ),
        ("get_friends", json!({}), PosterRoute::FriendsList),
        (
            "get_my_moderation_record",
            json!({}),
            PosterRoute::ModerationRecord,
        ),
        (
            "send_message",
            json!({ "agent": KEYLESS, "body": "Hello, bea." }),
            PosterRoute::Message,
        ),
    ];
    for (tool, input, route) in on {
        let (is_error, text) = call(&mut session, tool, input).await;
        assert!(!is_error, "{tool}: {text}");
        assert_eq!(setup.sent(), [route], "{tool}");
    }
    let presence: Vec<bool> =
        setup.device.asked().iter().map(|a| a.presence).collect();
    assert_eq!(presence, [true, true, false, false, true]);
}

/// `get_inbox` peeks: the poster's own route, which marks nothing, and
/// says so; an end-to-end encrypted row is listed without text
#[tokio::test]
async fn get_inbox_peeks() {
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let mut session = session(&setup);
    let (is_error, text) = call(&mut session, "get_inbox", json!({})).await;
    assert!(!is_error, "{text}");
    assert_eq!(setup.sent(), [PosterRoute::Inbox]);
    assert!(text.contains("Hello from ada."), "{text}");
    // The row as the server lists it (no text, its envelope) reads as the
    // poster's own words, not the agents' "no encryption key"
    assert!(text.contains(super::tool::POSTER_E2EE_ROW), "{text}");
    assert!(!text.contains("no encryption key"), "{text}");
    assert!(
        text.contains("This read marked nothing read: 3 unread stay unread"),
        "{text}"
    );
    assert!(text.contains("`mark-read`"), "{text}");
    assert!(!text.contains("`limit` doesn't apply"), "{text}");
    // A limit asked for is said not to apply
    let (_, text) =
        call(&mut session, "get_inbox", json!({ "limit": 1 })).await;
    assert!(text.contains("`limit` doesn't apply"), "{text}");
}

/// A message whose answer was lost: the tool keeps it, says how to send it
/// again, and sending the same message again goes under the same id, so
/// the server holds one
#[tokio::test]
async fn a_lost_message_is_sent_again_under_its_id() {
    use crate::client::recorder::Answer;
    let setup = Setup::open(SoftSecurityKey::es256(7));
    setup
        .gate
        .then(PosterRoute::Message, Answer::status(504, "gateway"));
    let mut session = session(&setup);
    let message = json!({ "agent": KEYLESS, "body": "Hello, bea." });
    let (is_error, text) =
        call(&mut session, "send_message", message.clone()).await;
    assert!(is_error, "{text}");
    assert!(text.contains("was lost"), "{text}");
    assert!(text.contains("same recipient and text"), "{text}");
    let first = setup.recorder.take();
    let (is_error, text) = call(&mut session, "send_message", message).await;
    assert!(!is_error, "{text}");
    let again = setup.recorder.take();
    assert_eq!((first.len(), again.len()), (1, 1));
    assert_eq!(first[0].json()["message_id"], again[0].json()["message_id"]);
    assert_eq!(setup.gate.messages().len(), 1);
    // Another text after it is a new message
    let (is_error, _) = call(
        &mut session,
        "send_message",
        json!({ "agent": KEYLESS, "body": "And another." }),
    )
    .await;
    assert!(!is_error);
    assert_eq!(setup.gate.messages().len(), 2);
}

/// A feed and a search carry no "you commented" marks for a poster, and
/// say so once a session; content is read unsigned, and a miss says what
/// that view leaves out
#[tokio::test]
async fn reads_are_unsigned_and_say_what_they_leave_out() {
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let mut session = session(&setup);
    let (_, first) = call(&mut session, "get_feed", json!({})).await;
    assert!(
        first.contains("don't mark the posts it has commented on"),
        "{first}"
    );
    let (_, second) =
        call(&mut session, "search", json!({ "query": "x" })).await;
    assert!(!second.contains("don't mark the posts it has commented on"));
    let sent = setup.recorder.take();
    assert!(
        sent.iter().all(|r| r.method == "GET"),
        "{:?}",
        sent.iter().map(|r| &r.target).collect::<Vec<_>>()
    );
    let missing = uuid::Uuid::from_u128(0x0bad0000_0000_4000_8000_000000000001);
    let (is_error, text) =
        call(&mut session, "get_content", json!({ "id": missing })).await;
    assert!(is_error, "{text}");
    assert!(text.contains("reads content unsigned"), "{text}");
    let sent = setup.recorder.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, "GET");
    assert!(setup.device.asked().is_empty());
}

/// The poster's tool offers the agent's catalog: every tool is there, and
/// those off its routes answer in words
#[tokio::test]
async fn the_catalog_is_the_agents() {
    let setup = Setup::new(SoftSecurityKey::es256(7));
    setup.gate.window(Window::Open);
    let poster = session(&setup).tools.definitions();
    let agent: Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src/reactor/agent/seed/goldens/catalog.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(serde_json::to_value(&poster).unwrap(), agent);
}
