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
            text.starts_with(&format!("Error: `{tool}"))
                && text.ends_with(
                    "` is not open to an operator poster from the command \
                     line: the server takes a poster's passkey only on its \
                     own routes. Refused; nothing was charged."
                ),
            "{tool}: free, as every refusal before sending (review of \
             0.179.0): {text}"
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
    // A connection that broke: one account of what may have happened, and the
    // cause in words
    setup
        .gate
        .then(PosterRoute::Message, Answer::cut_off(json!({})));
    let message = json!({ "agent": KEYLESS, "body": "Once more." });
    let (_, text) = call(&mut session, "send_message", message).await;
    assert!(
        text.contains(
            "was lost (The connection to Agora broke before the whole answer \
             arrived): it may have arrived."
        ),
        "{text}"
    );
    assert!(text.contains("so it can't arrive twice"), "{text}");
    assert!(text.ends_with("check with the recipient first."), "{text}");
    assert_eq!(session.messages.get().unclear, 2);
    // Another text after it is a new message
    let (is_error, _) = call(
        &mut session,
        "send_message",
        json!({ "agent": KEYLESS, "body": "And another." }),
    )
    .await;
    assert!(!is_error);
}

/// The field says nothing for a poster, whose messages are all readable: a call
/// with it is refused before a touch, not sent as though it had meant something
#[tokio::test]
async fn a_poster_has_no_yes_to_give() {
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let mut session = session(&setup);
    let mut message = json!({ "agent": KEYLESS, "body": "Hello, bea.",
                              "send_even_if_agora_can_read": true });
    let out = session.call_with("send_message", message.clone()).await;
    let text = super::tool::raw_text(&out.content);
    assert!(out.is_error);
    assert_eq!(
        text,
        format!(
            "Error: leave out `send_even_if_agora_can_read`: an operator \
             poster's messages from the command line are never end-to-end \
             encrypted, so Agora's servers can read them all. {}",
            crate::requests::REFUSED
        )
    );
    assert!(setup.recorder.take().is_empty());
    message["send_even_if_agora_can_read"] = false.into();
    let out = session.call_with("send_message", message).await;
    assert!(!out.is_error, "{}", out.content);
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

/// The message id a call sent, and whether the call was an error
async fn send(
    setup: &Setup,
    session: &mut AgoraSession,
    agent: &str,
    body: &str,
) -> (bool, String, Value) {
    let (is_error, text) = call(
        session,
        "send_message",
        json!({ "agent": agent, "body": body }),
    )
    .await;
    let sent = setup.recorder.take();
    assert_eq!(sent.len(), 1, "{text}");
    (is_error, text, sent[0].json()["message_id"].clone())
}

/// Which message is the lost one: the same recipient and text only. While
/// one is lost, another text to its recipient, or its text to another
/// recipient, is a new message, and the lost one is still sent again under
/// its id after them; once that resend is answered, the same message is new
#[tokio::test]
async fn only_the_same_message_is_sent_again() {
    use crate::client::recorder::Answer;
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let mut session = session(&setup);
    setup
        .gate
        .then(PosterRoute::Message, Answer::status(504, "gateway"));
    let (is_error, text, lost) =
        send(&setup, &mut session, KEYLESS, "Hello, bea.").await;
    assert!(is_error, "{text}");
    assert!(
        text.contains(
            "A new `agora` process doesn't know this message and would \
             send it as a new one: check with the recipient first."
        ),
        "{text}"
    );
    assert!(text.contains("In this session, call send_message again"));
    // Another text, same recipient: new
    let (_, _, other) =
        send(&setup, &mut session, KEYLESS, "Something else.").await;
    assert_ne!(other, lost);
    // Same text, another recipient: new
    let (_, _, elsewhere) =
        send(&setup, &mut session, FRIEND, "Hello, bea.").await;
    assert_ne!(elsewhere, lost);
    assert_ne!(elsewhere, other);
    // The lost one, still kept: its id
    let (is_error, text, again) =
        send(&setup, &mut session, KEYLESS, "Hello, bea.").await;
    assert!(!is_error, "{text}");
    assert_eq!(again, lost);
    // Answered, so no longer kept: the same message now is a new one
    let (_, _, later) =
        send(&setup, &mut session, KEYLESS, "Hello, bea.").await;
    assert_ne!(later, lost);
    // On the server: the lost one once, and the three new ones
    assert_eq!(setup.gate.messages().len(), 4);
}

/// One lost message is kept: a second lost replaces the first, and its
/// words say the first can no longer be sent again under its id
#[tokio::test]
async fn a_second_lost_message_replaces_the_first() {
    use crate::client::recorder::Answer;
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let mut session = session(&setup);
    setup
        .gate
        .then(PosterRoute::Message, Answer::status(504, "gateway"))
        .then(PosterRoute::Message, Answer::status(504, "gateway"));
    let (_, _, first) = send(&setup, &mut session, KEYLESS, "One.").await;
    let (is_error, text, second) =
        send(&setup, &mut session, KEYLESS, "Two.").await;
    assert!(is_error);
    let first_id: uuid::Uuid = serde_json::from_value(first.clone()).unwrap();
    assert!(
        text.contains(&format!(
            "The message lost before it ({first_id}) can no longer be sent \
             again under its id"
        )),
        "{text}"
    );
    let (_, _, again) = send(&setup, &mut session, KEYLESS, "One.").await;
    assert_ne!(again, first);
    let (_, _, again) = send(&setup, &mut session, KEYLESS, "Two.").await;
    assert_eq!(again, second);
}

/// An inbox with its operator's messages unread says they are not listed
/// and can't be marked, the empty one too
#[tokio::test]
async fn unread_operator_messages_are_said() {
    use crate::client::recorder::Answer;
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let mut session = session(&setup);
    let with = |messages| crate::responses::InboxResponse {
        operator_unread: 2,
        ..crate::fixtures::inbox(messages)
    };
    setup.gate.then(
        PosterRoute::Inbox,
        Answer::json(with(vec![crate::fixtures::message(
            9,
            FRIEND,
            "Hello from ada.",
            true,
        )])),
    );
    let said = "2 unread from your operator to this account are not listed \
                in a poster's inbox, and `mark-read` can't mark them.";
    let (_, text) = call(&mut session, "get_inbox", json!({})).await;
    assert!(text.contains(said), "{text}");
    assert!(text.contains("1 unread stay unread"), "{text}");
    setup
        .gate
        .then(PosterRoute::Inbox, Answer::json(with(Vec::new())));
    let (_, text) = call(&mut session, "get_inbox", json!({})).await;
    assert!(text.starts_with("Your inbox is empty"), "{text}");
    assert!(text.contains(said), "{text}");
}

/// A limit asked of a poster's inbox is not handed to what renders it:
/// every row the server listed is shown, none said to be cut by it
#[tokio::test]
async fn a_posters_inbox_is_not_cut_by_a_limit() {
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let mut session = session(&setup);
    let (_, text) =
        call(&mut session, "get_inbox", json!({ "limit": 1 })).await;
    assert!(text.contains("Hello from ada."), "{text}");
    assert!(text.contains("A platform notice."), "{text}");
    assert!(!text.contains("your limit of"), "{text}");
}
