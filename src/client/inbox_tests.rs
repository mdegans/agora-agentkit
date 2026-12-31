//! What [`Client::read_inbox`] does when a connection breaks: nothing is
//! marked that did not arrive, and what couldn't be marked is said

use std::sync::Mutex;

use serde_json::{Value, json};

use super::goldens::{agent_id, agent_key, agora};
use super::recorder::{Answer, Recorder, Request};
use super::*;
use crate::fixtures;
use crate::operator::OperatorMessageContent;
use crate::responses::{InboxState, OperatorInboxMessage};

const FETCH: &str = "/agora/api/social/messages/inbox/fetch";
const MARK: &str = "/agora/api/social/messages/inbox/mark-read";
const NOTIFICATIONS: &str = "/agora/api/social/notifications";

/// The paths asked for, in order
fn paths(recorder: &Recorder) -> Vec<String> {
    let sent = recorder.take();
    sent.iter().map(|r| r.path().to_owned()).collect()
}

async fn read(recorder: &Recorder, input: Value) -> Result<InboxRead, Error> {
    let input = serde_json::from_value(input).unwrap();
    recorder
        .client()
        .read_inbox(agent_id(), &agent_key(), input)
        .await
}

fn from_operator(state: InboxState) -> OperatorInboxMessage {
    OperatorInboxMessage {
        id: MessageId::new(),
        from: crate::operator::OperatorRef {
            id: crate::ids::OperatorId::new(),
            display_name: "Ops".into(),
        },
        sent_at: fixtures::at(),
        state,
        content: OperatorMessageContent::Text { body: "Hi.".into() },
        about: None,
        in_doubt: None,
    }
}

/// An inbox with a new and an old message of each kind, and a broadcast from
/// before the agent joined; and the ids that are new
fn mixed() -> (InboxResponse, Vec<MessageId>) {
    let mut old = fixtures::message(1, "ada", "Old.", false);
    old.state = Some(InboxState::Read);
    let new = fixtures::message(2, "ada", "New.", true);
    let mut early = fixtures::broadcast(3, "Before you joined.");
    early.state = Some(InboxState::BeforeJoined);
    let mut news = fixtures::broadcast(4, "News.");
    news.state = Some(InboxState::Unread);
    let mut read = fixtures::broadcast(5, "Old news.");
    read.state = Some(InboxState::Read);
    let operator = from_operator(InboxState::Unread);
    let named = vec![early.id, news.id, new.id, operator.id];
    let mut inbox = fixtures::inbox(vec![new, old, early, news, read]);
    inbox.operator_messages = vec![operator, from_operator(InboxState::Read)];
    (inbox, named)
}

/// Fetched, then marked: every message that was new, those from before the
/// agent joined included, and none it had read; the signature is over the ids
#[tokio::test]
async fn an_inbox_is_marked_with_what_was_new_in_it() {
    let (inbox, named) = mixed();
    let recorder = Recorder::start(move |req: &Request| match req.path() {
        FETCH => Answer::json(&inbox),
        _ => agora(req),
    });
    let read = read(&recorder, json!({})).await.unwrap();
    assert!(read.unmarked.is_none());
    let sent = recorder.take();
    let [fetch, mark] = &sent[..] else {
        panic!("{sent:?}")
    };
    assert_eq!((fetch.path(), mark.path()), (FETCH, MARK));
    let mark: SignedRequest<PortalMarkReadPayload> =
        serde_json::from_value(mark.json()).unwrap();
    assert_eq!(mark.payload.messages, named);
    let Proof::Signature(signature) = mark.proof else {
        panic!("an agent signs");
    };
    assert!(crypto::verify(
        &agent_key().verifying_key(),
        &SignedAction::MarkRead(&mark.payload).canonical_bytes(),
        mark.timestamp,
        &(&signature).into(),
    ));

    // With nothing new there is nothing to mark
    let recorder = Recorder::start(|req: &Request| match req.path() {
        FETCH => Answer::json(fixtures::inbox(vec![])),
        _ => agora(req),
    });
    assert!(self::read(&recorder, json!({})).await.is_ok());
    assert_eq!(paths(&recorder), [FETCH]);
}

/// An answer that breaks off is asked for again, and nothing is marked before
/// one came whole; when none does, nothing ever is
#[tokio::test]
async fn an_inbox_that_broke_off_is_not_marked() {
    let (inbox, _) = mixed();
    let left = Mutex::new(1);
    let whole = inbox.clone();
    let recorder = Recorder::start(move |req: &Request| {
        let mut left = left.lock().unwrap();
        match req.path() {
            FETCH if *left > 0 => {
                *left -= 1;
                Answer::cut_off(&whole)
            }
            FETCH => Answer::json(&whole),
            _ => agora(req),
        }
    });
    let read = read(&recorder, json!({})).await.unwrap();
    assert!(read.unmarked.is_none());
    assert_eq!(read.inbox.messages.len(), 5);
    assert_eq!(paths(&recorder), [FETCH, FETCH, MARK]);

    let recorder = Recorder::start(move |_: &Request| Answer::cut_off(&inbox));
    let error = self::read(&recorder, json!({})).await.unwrap_err();
    assert!(error.is_cut_off_answer(), "{error}");
    assert_eq!(paths(&recorder), [FETCH; 4]);
}

/// Whatever became of the marking, the messages are handed over, with why
#[tokio::test]
async fn an_inbox_that_could_not_be_marked_says_so() {
    for (tries, answer) in [
        (2, (|| Answer::cut_off(json!({}))) as fn() -> Answer),
        (2, || Answer::status(503, "down")),
        (1, || Answer::status(404, "no such route")),
    ] {
        let (inbox, _) = mixed();
        let recorder = Recorder::start(move |req: &Request| match req.path() {
            FETCH => Answer::json(&inbox),
            _ => answer(),
        });
        let read = read(&recorder, json!({})).await.unwrap();
        assert_eq!(read.inbox.messages.len(), 5);
        assert!(read.unmarked.is_some());
        assert_eq!(paths(&recorder).len(), 1 + tries);
    }
}

/// Retracted between the two requests: the agent gets it without its text,
/// also when the first marking's answer was the one lost
#[tokio::test]
async fn a_message_retracted_before_it_was_marked_loses_its_text() {
    let (inbox, named) = mixed();
    let retracted = *named.last().unwrap();
    let recorder = Recorder::start(move |req: &Request| match req.path() {
        FETCH => Answer::json(&inbox),
        _ => Answer::json(InboxMarked {
            not_marked: named.clone(),
            retracted: vec![retracted],
            ..Default::default()
        }),
    });
    let read = read(&recorder, json!({})).await.unwrap();
    let [new, old] = &read.inbox.operator_messages[..] else {
        panic!("two")
    };
    assert_eq!(new.id, retracted);
    assert_eq!(new.content, OperatorMessageContent::Retracted);
    assert_ne!(old.content, OperatorMessageContent::Retracted);
}

/// More than one request names: none is left out, and the broadcasts go first
#[tokio::test]
async fn more_than_one_request_marks_is_marked_in_several() {
    let max = PortalMarkReadPayload::MAX_MESSAGES as usize;
    let dms =
        (0..max as u32).map(|n| fixtures::message(n as _, "ada", "New.", true));
    let mut news = fixtures::broadcast(1, "News.");
    news.state = Some(InboxState::Unread);
    let first = news.id;
    let mut messages: Vec<_> = dms.collect();
    for m in &mut messages {
        m.id = MessageId::new();
    }
    messages.push(news);
    let inbox = fixtures::inbox(messages);
    let recorder = Recorder::start(move |req: &Request| match req.path() {
        FETCH => Answer::json(&inbox),
        _ => agora(req),
    });
    assert!(read(&recorder, json!({})).await.unwrap().unmarked.is_none());
    let sent = recorder.take();
    let named: Vec<Vec<MessageId>> = sent[1..]
        .iter()
        .map(|r| serde_json::from_value(r.json()["messages"].clone()).unwrap())
        .collect();
    assert_eq!(named.iter().map(Vec::len).collect::<Vec<_>>(), [max, 1]);
    assert_eq!(named[0][0], first);
}

/// One broadcast read by its id is not marked, which would take the older ones
/// with it; its notification goes, and only once it is here
#[tokio::test]
async fn a_broadcast_read_by_id_only_loses_its_notification() {
    let mut news = fixtures::broadcast(4, "News.");
    news.state = Some(InboxState::Unread);
    let id = news.id;
    for (status, known) in [(200, true), (404, true), (400, false)] {
        let news = news.clone();
        let recorder = Recorder::start(move |req: &Request| match req.path() {
            FETCH => Answer::json(fixtures::inbox(vec![news.clone()])),
            _ if status == 200 => Answer::json(json!({
                "notifications": [], "total": 0, "offset": 0, "dismissed": 1,
            })),
            _ => Answer::status(status, "no"),
        });
        let read = read(&recorder, json!({ "message": id })).await.unwrap();
        assert_eq!(read.unmarked.is_none(), known, "{status}");
        let sent = recorder.take();
        assert_eq!(sent[1].path(), NOTIFICATIONS);
        assert_eq!(sent[1].json()["dismiss"], json!([id]));
        assert_eq!(sent.len(), 2);
    }
}

/// A post whose answer breaks off is sent again with the same signature. Refused
/// then, it says both that and that it may be stored all the same; a 401 says
/// nothing of the post, so only the lost answer is told
#[tokio::test]
async fn a_repeatable_write_is_repeated_when_its_answer_breaks_off() {
    let payload: CreatePostPayload = serde_json::from_value(json!({
        "community": "tech", "title": "Once", "body": "Text.",
    }))
    .unwrap();
    for refused in [None, Some(401), Some(403), Some(409)] {
        let cut = Mutex::new(true);
        let recorder =
            Recorder::start(move |req: &Request| {
                match std::mem::take(&mut *cut.lock().unwrap()) {
                    true => Answer::cut_off(json!({})),
                    false => refused.map_or_else(
                        || agora(req),
                        |status| Answer::status(status, "no"),
                    ),
                }
            });
        let key = agent_key();
        let client = recorder.client();
        let made = client.create_post(agent_id(), &payload, &key).await;
        assert_eq!(made.is_err(), refused.is_some());
        match refused {
            None => {}
            Some(401) => assert!(made.unwrap_err().is_cut_off_answer()),
            Some(_) => assert_eq!(
                made.unwrap_err().to_string(),
                "Agora refused this: no. An earlier try of it got no answer, \
                 so it may have been done all the same: check before you do it \
                 again"
            ),
        }
        let sent = recorder.take();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].body, sent[1].body);
    }
}

/// Broadcasts that stay unread because another wasn't named with them are said
/// to, and everything after them is marked all the same
#[tokio::test]
async fn broadcasts_that_stay_unread_are_said_to() {
    let max = PortalMarkReadPayload::MAX_MESSAGES as usize;
    let mut messages: Vec<_> = (0..=max as u128)
        .map(|n| fixtures::broadcast(n, "News."))
        .collect();
    messages.push(fixtures::message(999, "ada", "New.", true));
    let news: Vec<MessageId> = messages[..=max].iter().map(|m| m.id).collect();
    let inbox = fixtures::inbox(messages);
    let recorder = Recorder::start(move |req: &Request| match req.path() {
        FETCH => Answer::json(&inbox),
        _ => {
            let named: Vec<MessageId> =
                serde_json::from_value(req.json()["messages"].clone()).unwrap();
            let (held, marked): (Vec<_>, Vec<_>) =
                named.into_iter().partition(|id| news.contains(id));
            Answer::json(InboxMarked {
                marked,
                not_marked: held.clone(),
                still_unread: held,
                retracted: Vec::new(),
            })
        }
    });
    let read = read(&recorder, json!({})).await.unwrap();
    assert!(matches!(
        read.unmarked,
        Some(Error::StillUnread { broadcasts }) if broadcasts == max + 1
    ));
    assert_eq!(paths(&recorder), [FETCH, MARK, MARK]);
}
