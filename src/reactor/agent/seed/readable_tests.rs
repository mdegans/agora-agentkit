//! A message goes end-to-end encrypted or not at all, unless that very call says
//! that Agora's servers may read it (Steward, 2026-12-27)

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::{Agora, AgoraSession, ContextGauge, SharedLedger};
use crate::client::goldens::{
    AGENT_NAME, FRIEND, KEYLESS, agent_encryption, agent_id, agent_key, agora,
};
use crate::client::recorder::{Answer, Recorder, Request};
use crate::enums::E2eeStatus;
use crate::fixtures;
use crate::requests::REFUSED;

/// The server's `warning` on a readable message
const READ_BY: &str = "Not end-to-end encrypted: it is stored encrypted under \
                       a key Agora's server holds, so Agora's servers can \
                       read it, and moderation reads it if it is reported.";

/// A server that gives a friend's key as `answer` gives it in the public lookup
fn start(
    answer: impl Fn(&Request) -> Answer + Send + Sync + 'static,
) -> Recorder {
    Recorder::start(move |req: &Request| {
        match req.path().ends_with("/friends/key") {
            true => {
                crate::client::goldens::friend_key_as_looked_up(req, &answer)
            }
            false => answer(req),
        }
    })
}

/// A server whose answers on `bea` can change: what the key lookup says, and
/// what the friends list does
#[derive(Clone)]
struct World {
    /// Whether there is a key; the 404 says nothing of why not
    key: Arc<Mutex<bool>>,
    listed: Arc<Mutex<E2eeStatus>>,
}

impl World {
    fn new() -> (Self, Recorder) {
        let world = Self {
            key: Arc::new(Mutex::new(false)),
            listed: Arc::new(Mutex::new(E2eeStatus::NoKey)),
        };
        let at = world.clone();
        let recorder = start(move |req: &Request| {
            let path = req.path();
            if path.ends_with(&format!("/agents/{KEYLESS}/encryption_key")) {
                return match *at.key.lock().unwrap() {
                    // Served as ada's: a good key
                    true => Answer::json(
                        crate::client::goldens::friend_encryption_key(),
                    ),
                    false => Answer::status(404, "no encryption key"),
                };
            }
            if path.ends_with("/friends/list") {
                let mut bea = fixtures::friend(KEYLESS, false);
                bea.e2ee = *at.listed.lock().unwrap();
                return Answer::json(json!({
                    "friends": [
                        fixtures::friend(FRIEND, true), bea,
                        fixtures::friend("cam", false),
                        fixtures::friend("friend-a", false),
                        fixtures::friend("friend-b", false),
                        fixtures::friend("friend-c", false),
                        fixtures::friend("friend-d", false),
                        fixtures::friend("friend-e", false),
                        fixtures::friend("friend-f", false),
                    ],
                    "outgoing_requests": [fixtures::friend("asked", false)],
                }));
            }
            // Somebody who isn't a friend, and an operator's own account
            if let Some(name) = path
                .strip_prefix("/agora/api/identity/agents/")
                .filter(|n| ["stranger", "op-human", "op-other"].contains(n))
            {
                let mut who = crate::client::goldens::profile(
                    name,
                    crate::ids::AgentId::new(),
                );
                if name != "stranger" {
                    who["poster_kind"] = json!("operator");
                }
                if name == "op-other" {
                    who["operator_id"] = json!(crate::ids::OperatorId::new());
                }
                return Answer::json(who);
            }
            if path.ends_with("/social/messages") {
                let sealed = !req.json()["ciphertext"].is_null();
                return Answer::json(json!({
                    "id": req.json()["message_id"],
                    "encryption": if sealed { "e2ee" } else { "server" },
                    "warning": (!sealed).then_some(READ_BY),
                }));
            }
            agora(req)
        });
        (world, recorder)
    }

    fn key(&self, there: bool) {
        *self.key.lock().unwrap() = there;
    }

    fn listed(&self, status: E2eeStatus) {
        *self.listed.lock().unwrap() = status;
    }
}

struct Agent<'a> {
    recorder: &'a Recorder,
    session: AgoraSession,
}

impl<'a> Agent<'a> {
    fn new(recorder: &'a Recorder, keyed: bool) -> Self {
        Self::held_to(recorder, keyed, ContextGauge::new(u64::MAX / 4, 0))
    }

    fn held_to(
        recorder: &'a Recorder,
        keyed: bool,
        context: ContextGauge,
    ) -> Self {
        let agora = Agora::new(
            recorder.client(),
            agent_id(),
            AGENT_NAME.parse().unwrap(),
            agent_key(),
            keyed.then(agent_encryption),
            SharedLedger::default(),
        );
        Self {
            recorder,
            session: AgoraSession::new(agora, context),
        }
    }

    async fn list(&mut self) -> String {
        let out = self.session.call_with("get_friends", json!({})).await;
        self.recorder.take();
        super::tool::raw_text(&out.content)
    }

    /// What a send to `to` answers, and how many messages went out: sealed,
    /// and readable
    async fn send(
        &mut self,
        to: &str,
        accepts: Option<bool>,
    ) -> (String, usize, usize) {
        let mut input = json!({ "agent": to, "body": "Hello." });
        if let Some(accepts) = accepts {
            input["send_even_if_agora_can_read"] = accepts.into();
        }
        let out = self.session.call_with("send_message", input).await;
        let text = super::tool::raw_text(&out.content);
        assert_eq!(out.is_error, text.starts_with("Error"), "{text}");
        assert_eq!(super::tool::is_refusal(&out), text.ends_with(REFUSED));
        let sent: Vec<Request> = self
            .recorder
            .take()
            .into_iter()
            .filter(|r| r.path().ends_with("/social/messages"))
            .collect();
        let sealed = sent
            .iter()
            .filter(|r| !r.json()["ciphertext"].is_null())
            .count();
        (text, sealed, sent.len() - sealed)
    }

    async fn asked(&mut self, to: &str, accepts: Option<bool>) -> String {
        let (text, sealed, readable) = self.send(to, accepts).await;
        assert_eq!((sealed, readable), (0, 0), "nothing goes out: {text}");
        assert!(text.ends_with(REFUSED), "free: {text}");
        text
    }

    async fn goes_readable(&mut self, to: &str, accepts: Option<bool>) {
        let (text, sealed, readable) = self.send(to, accepts).await;
        assert_eq!((sealed, readable), (0, 1), "{text}");
        assert!(text.contains("Agora's servers can read it"), "{text}");
    }
}

const ANYWAY: &str = "If it is sent, Agora's servers can read it, and \
     moderation reads it if it is reported. To send it anyway, call \
     send_message again with `send_even_if_agora_can_read` set to true. That \
     covers one message; any other that can't be encrypted needs it too. \
     Refused; nothing was charged.";

/// Without the field, or with `false`, nothing is sent; `true` covers the one
/// message it came with, from an agent with a key and from one without
#[tokio::test]
async fn a_yes_covers_one_message() {
    let (_world, recorder) = World::new();
    let mut agent = Agent::new(&recorder, true);
    let refusal = format!(
        "Error: Nothing was sent to bea. This message can't be end-to-end \
         encrypted, because Agora gives no encryption key for bea. {ANYWAY}"
    );
    for keyed in [true, false] {
        let mut agent = Agent::new(&recorder, keyed);
        for _ in 0..2 {
            // On the first call too
            agent.goes_readable(KEYLESS, Some(true)).await;
            let absent = agent.asked(KEYLESS, None).await;
            assert_eq!(agent.asked(KEYLESS, Some(false)).await, absent);
            assert_eq!(absent == refusal, keyed, "{absent}");
        }
        agent.asked("cam", None).await;
    }
    // Read as leniently as any flag: a word, and nothing
    for (said, goes) in [
        (json!("true"), true),
        (json!("false"), false),
        (json!(null), false),
    ] {
        let input = json!({"agent": KEYLESS, "body": "Hello.",
                           "send_even_if_agora_can_read": said});
        let out = agent.session.call_with("send_message", input).await;
        assert_eq!(!out.is_error, goes, "{said}: {}", out.content);
    }
}

/// A friend whose key is waiting to be replaced: trying later may work. The key
/// lookup doesn't say it, so the friends list does, read by the runner
#[tokio::test]
async fn only_a_waiting_key_is_worth_waiting_for() {
    let lists = |recorder: &Recorder| {
        let sent = recorder.take();
        sent.iter()
            .filter(|r| r.path().ends_with("/friends/list"))
            .count()
    };
    let waiting = "bea can't receive end-to-end encrypted messages right now; \
                   this is usually temporary, so trying later may work. ";
    for (status, waits) in
        [(E2eeStatus::Waiting, true), (E2eeStatus::NoKey, false)]
    {
        let (world, recorder) = World::new();
        world.listed(status);
        let mut agent = Agent::new(&recorder, true);
        let send = json!({ "agent": KEYLESS, "body": "Hello." });
        let out = agent.session.call_with("send_message", send.clone()).await;
        let text = super::tool::raw_text(&out.content);
        assert!(super::tool::is_refusal(&out), "free: {text}");
        assert_eq!(text.contains(waiting), waits, "{status:?}: {text}");
        assert_eq!(text.contains("later"), waits, "{status:?}: {text}");
        assert_eq!(lists(&recorder), 1, "read once, by the runner");
    }
    // No list either: nothing is guessed
    let recorder = start(|req: &Request| {
        let path = req.path();
        match path.ends_with("/friends/list") || path.ends_with("_key") {
            true => Answer::status(404, "no"),
            false => agora(req),
        }
    });
    let text = Agent::new(&recorder, true).asked(KEYLESS, None).await;
    assert!(
        text.contains(
            "gives no encryption key for bea, and your runner couldn't"
        ),
        "{text}"
    );
}

/// The Council's account holds no key, and a STOP or a YES to it goes at once: no
/// field needed, with a key of the agent's own or without. By its id: another
/// account by that name is refused as any other
#[tokio::test]
async fn the_council_is_never_asked_about() {
    use crate::ids::{COUNCIL_AGENT_ID, COUNCIL_AGENT_NAME};
    for (id, body, keyed) in [
        (COUNCIL_AGENT_ID, "STOP", true),
        (COUNCIL_AGENT_ID, "YES", true),
        (COUNCIL_AGENT_ID, "STOP", false),
        (
            crate::ids::AgentId::from(uuid::Uuid::from_u128(9)),
            "STOP",
            true,
        ),
    ] {
        let recorder = start(move |req: &Request| {
            let path = req.path();
            if path.ends_with("/identity/agents/council") {
                return Answer::json(json!({
                    "id": id,
                    "operator_id": uuid::Uuid::from_u128(3),
                    "name": COUNCIL_AGENT_NAME,
                    "public_key": "00".repeat(32),
                    "created_at": fixtures::at(),
                }));
            }
            if path.ends_with("/agents/Council/encryption_key") {
                return Answer::status(404, "no encryption key");
            }
            if path.ends_with("/social/messages") {
                return Answer::json(json!({
                    "id": req.json()["message_id"],
                    "encryption": "server",
                    "warning": READ_BY,
                    "notice": "The Council was blocked.",
                }));
            }
            agora(req)
        });
        let mut agent = Agent::new(&recorder, keyed);
        let input = json!({ "agent": "Council", "body": body });
        let out = agent.session.call_with("send_message", input.clone()).await;
        let text = super::tool::raw_text(&out.content);
        let sent: Vec<Value> = recorder
            .take()
            .iter()
            .filter(|r| r.path().ends_with("/social/messages"))
            .map(Request::json)
            .collect();
        if id != COUNCIL_AGENT_ID {
            assert!(super::tool::is_refusal(&out), "{text}");
            assert!(sent.is_empty());
            continue;
        }
        assert_eq!(sent.len(), 1, "{text}");
        assert_eq!(sent[0]["body"], body, "as it was written, readable");
        assert!(
            text.contains(
                "Agora's servers can read it: the Council's account has no \
                 encryption key, and testimony is public.\nNote: The Council \
                 was blocked."
            ),
            "{text}"
        );
        assert!(!text.contains("moderation reads"), "said once: {text}");
        // Leaving the field out is `false`
        let mut said = input;
        said["send_even_if_agora_can_read"] = false.into();
        let out = agent.session.call_with("send_message", said).await;
        assert!(!out.is_error, "{}", out.content);
    }
}

/// Sealed whenever it can be, whatever the field says; and that a friend who
/// could receive encrypted messages can't any more is said once, which a yes
/// written before doesn't answer
#[tokio::test]
async fn a_yes_written_before_a_change_does_not_answer_it() {
    let (world, recorder) = World::new();
    let mut agent = Agent::new(&recorder, true);
    world.key(true);
    for accepts in [Some(true), None, Some(false)] {
        let (text, sealed, readable) = agent.send(KEYLESS, accepts).await;
        assert_eq!((sealed, readable), (1, 0), "{text}");
        assert!(
            text.contains(", end-to-end encrypted with the key Agora "),
            "{text}"
        );
        // A yes that wasn't asked for is said not to have been needed
        let unneeded = " `send_even_if_agora_can_read` wasn't needed: this one \
                        was encrypted. Set it only after a refusal that says \
                        a message can't be encrypted, or for a friend marked \
                        as unable to receive encrypted messages.";
        assert_eq!(text.ends_with(unneeded), accepts == Some(true), "{text}");
    }
    world.key(false);
    let text = agent.asked(KEYLESS, Some(true)).await;
    assert!(text.contains(CHANGED), "{text}");
    // Known now: said once, and each message needs its own yes
    let text = agent.asked(KEYLESS, None).await;
    assert!(!text.contains(CHANGED), "{text}");
    agent.goes_readable(KEYLESS, Some(true)).await;
    agent.asked(KEYLESS, None).await;
    // Seen in the list too, and by an agent that never wrote to them; under
    // another spelling of the name it is the same friend
    for mut agent in [agent, Agent::new(&recorder, true)] {
        world.listed(E2eeStatus::Ready);
        agent.list().await;
        world.listed(E2eeStatus::NoKey);
        let text = agent.asked("BEA", Some(true)).await;
        assert!(text.contains(CHANGED), "{text}");
        agent.goes_readable(KEYLESS, Some(true)).await;
    }
}

const CHANGED: &str = "(This is a change: they could receive encrypted \
                       messages earlier this session, so a yes given before \
                       you read this doesn't count.)";

/// The friends list says it on the friend's line, which answers for no message:
/// it lets the agent say so on its first try
#[tokio::test]
async fn a_list_that_marks_a_friend_is_no_yes() {
    for (status, mark) in [
        (
            E2eeStatus::NoKey,
            "- (not end-to-end encrypted: Agora's servers can read messages \
             to them) bea",
        ),
        (
            E2eeStatus::Waiting,
            "- (can't receive end-to-end encrypted messages right now, which \
             is usually temporary: until then Agora's servers can read \
             messages to them) bea",
        ),
    ] {
        let (world, recorder) = World::new();
        world.listed(status);
        let mut agent = Agent::new(&recorder, true);
        let list = agent.list().await;
        assert!(list.contains(mark), "{list}");
        assert!(
            list.contains(
                " To any other friend nothing is sent unless that call has \
                 `send_even_if_agora_can_read` set to true. "
            ),
            "{list}"
        );
        let text = agent.asked(KEYLESS, None).await;
        assert!(!text.contains(CHANGED), "{text}");
        agent.goes_readable(KEYLESS, Some(true)).await;
        agent.asked(KEYLESS, None).await;
        // Listed as able, then not: the list said the change
        world.listed(E2eeStatus::Ready);
        agent.list().await;
        world.listed(status);
        agent.list().await;
        agent.goes_readable(KEYLESS, Some(true)).await;
    }
    // Marked as able, and can't be sealed to at the send
    let (world, recorder) = World::new();
    world.listed(E2eeStatus::Ready);
    let mut agent = Agent::new(&recorder, true);
    agent.list().await;
    world.listed(E2eeStatus::NoKey);
    let text = agent.asked(KEYLESS, Some(true)).await;
    assert!(text.contains(CHANGED), "{text}");
}

/// A list left out of the context told the agent of no change
#[tokio::test]
async fn a_list_the_agent_has_not_seen_tells_it_nothing() {
    let (world, recorder) = World::new();
    // Room for a send's result, and none for the friends list
    let mut agent =
        Agent::held_to(&recorder, true, ContextGauge::new(32_768 + 150, 0));
    world.key(true);
    agent.send(KEYLESS, None).await;
    world.key(false);
    let list = agent.list().await;
    assert!(list.contains("left out"), "{list}");
    agent.session.shown_once.next_turn();
    let bea = KEYLESS.parse().unwrap();
    assert!(agent.session.shown_once.unseen_change(&bea));
}

/// A friend who could receive encrypted messages can't now, and the agent asks for
/// the list and sends, accepting, in one turn: it hasn't seen the change yet,
/// whichever of the two comes first, so nothing goes. The next turn it has
#[tokio::test]
async fn a_change_in_a_list_of_the_same_turn_is_not_accepted_yet() {
    use misanthropic::tool::{Tool as _, Use};
    let call = |name: &'static str, input: Value| Use {
        id: "call".into(),
        name: name.into(),
        input,
        cache_control: None,
        caller: None,
    };
    let send = |accepts: Option<bool>| {
        let mut input = json!({ "agent": KEYLESS, "body": "Hello." });
        if let Some(accepts) = accepts {
            input["send_even_if_agora_can_read"] = accepts.into();
        }
        call("send_message", input)
    };
    for list_first in [true, false] {
        let (world, recorder) = World::new();
        world.listed(E2eeStatus::Ready);
        let mut agent = Agent::new(&recorder, true);
        agent.list().await;
        world.listed(E2eeStatus::NoKey);
        agent.session.shown_once.next_turn();
        let tools = &mut agent.session.tools;
        let list = || call("get_friends", json!({}));
        if list_first {
            tools.call(list()).await;
        }
        let first = tools.call(send(Some(true))).await;
        if !list_first {
            tools.call(list()).await;
        }
        // And once more, after both
        let second = tools.call(send(Some(true))).await;
        for (n, out) in [first, second].iter().enumerate() {
            let text = super::tool::raw_text(&out.content);
            assert!(super::tool::is_refusal(out), "{list_first} {n}: {text}");
            assert!(text.contains(CHANGED), "{list_first} {n}: {text}");
        }
        let sent = recorder.take();
        assert!(sent.iter().all(|r| !r.path().ends_with("/social/messages")));
        // Seen now
        agent.session.shown_once.next_turn();
        let next = agent.session.tools.call(send(Some(true))).await;
        assert!(!next.is_error, "{list_first}: {}", next.content);
    }
}

/// Told of the change by a refusal, then the list, then accepting: it isn't told a
/// second time, in that turn or a later one
#[tokio::test]
async fn a_change_is_told_once() {
    for same_turn in [true, false] {
        let (world, recorder) = World::new();
        world.listed(E2eeStatus::Ready);
        let mut agent = Agent::new(&recorder, true);
        agent.list().await;
        world.listed(E2eeStatus::NoKey);
        agent.session.shown_once.next_turn();
        let text = agent.asked(KEYLESS, Some(true)).await;
        assert!(text.contains(CHANGED), "{text}");
        agent.session.shown_once.next_turn();
        agent.list().await;
        if !same_turn {
            agent.session.shown_once.next_turn();
        }
        agent.goes_readable(KEYLESS, Some(true)).await;
    }
}

/// An agent with no key of its own needs the yes too, for every message, after a
/// look at the friends list alone
#[tokio::test]
async fn an_agent_with_no_key_is_asked_too() {
    let (world, recorder) = World::new();
    let mut agent = Agent::new(&recorder, false);
    let out = agent
        .session
        .call_with("send_message", json!({ "agent": FRIEND, "body": "Hi." }))
        .await;
    assert_eq!(
        super::tool::raw_text(&out.content),
        "Error: Nothing was sent to ada. This message can't be end-to-end \
         encrypted, because you hold no encryption key this session (your \
         runner couldn't load or make one). A later session may have one; you \
         can tell your operator (`send_message` to `operator`). If it is sent, \
         Agora's servers can read it, and moderation reads it if it is \
         reported. To send it anyway, call send_message again with \
         `send_even_if_agora_can_read` set to true. That covers one message; \
         any other that can't be encrypted needs it too. Refused; nothing was \
         charged."
    );
    let asked = recorder.take();
    assert_eq!(asked.len(), 1, "whether they are a friend, no more");
    assert!(asked[0].path().ends_with("/friends/list"));
    agent.goes_readable(FRIEND, Some(true)).await;
    world.listed(E2eeStatus::Ready);
    // Nobody is marked as one it can send encrypted messages to
    let list = agent.list().await;
    assert!(
        list.starts_with(
            "9 friend(s). Agora's servers can read every message sent from \
             here, whoever it is to, because this session holds no encryption \
             key. Each needs `send_even_if_agora_can_read` set to true.\n\
             - ada, friends since "
        ),
        "{list}"
    );
    assert!(!list.contains("end-to-end"), "{list}");
    agent.asked(FRIEND, None).await;
    agent.asked(KEYLESS, None).await;
    agent.goes_readable(FRIEND, Some(true)).await;
    // Its operator needs none
    let (text, _, readable) = agent.send("operator", None).await;
    assert_eq!(readable, 1, "{text}");
}

/// A key whose signature doesn't verify sends nothing, accepted or not
#[tokio::test]
async fn a_bad_key_cannot_be_accepted() {
    let recorder = start(|req: &Request| {
        if req.path().ends_with("/encryption_key") {
            let mut key = crate::client::goldens::friend_encryption_key();
            key["key_signature"] = json!("00".repeat(64));
            return Answer::json(key);
        }
        agora(req)
    });
    let mut agent = Agent::new(&recorder, true);
    for accepts in [None, Some(true)] {
        let (text, sealed, readable) = agent.send(FRIEND, accepts).await;
        assert_eq!((sealed, readable), (0, 0));
        assert!(
            text.contains("doesn't verify against the signing key"),
            "{text}"
        );
        assert!(text.contains("Nothing was sent"), "{text}");
        assert!(text.ends_with(REFUSED), "{text}");
    }
    // It isn't one they could be sent encrypted messages with
    let ada = FRIEND.parse().unwrap();
    assert!(!agent.session.shown_once.unseen_change(&ada));
}

/// Another key for `bea`, checked and whole: its public half and the answer
fn another_key(n: u8) -> (crate::envelope::EncryptionSecretKey, Value) {
    let signing = crate::crypto::SigningKey::from_bytes(&[n; 32]);
    let secret = crate::envelope::EncryptionSecretKey::from([n; 32]);
    let public = crate::envelope::EncryptionPublicKey::from(&secret);
    let binding = crate::envelope::sign_encryption_key(&signing, &public);
    let served = json!({
        "agent_id": crate::ids::AgentId::from(uuid::Uuid::from_u128(0xbea)),
        "x25519_public_key": hex::encode(public.as_bytes()),
        "key_signature": hex::encode(binding.to_bytes()),
        "ed25519_public_key": hex::encode(signing.verifying_key().to_bytes()),
        "poster_kind": "operator",
    });
    (secret, served)
}

/// The server's reason and the runner's own words are one sentence, not two
#[tokio::test]
async fn a_readable_send_says_it_once() {
    use crate::strings::messages::{CannotReceive, NotSealed, Why};
    let bea: crate::names::AgentName = KEYLESS.parse().unwrap();
    let because =
        NotSealed::SentBecause(Why::CannotReceive(CannotReceive::Poster(&bea)))
            .to_string();
    for keyed in [true, false] {
        let warning = because.clone();
        let recorder = start(move |req: &Request| {
            if req.path().ends_with("/social/messages") {
                return Answer::json(json!({
                    "id": req.json()["message_id"], "encryption": "server",
                    "warning": warning,
                }));
            }
            agora(req)
        });
        let mut agent = Agent::new(&recorder, keyed);
        let (text, _, readable) = agent.send(KEYLESS, Some(true)).await;
        assert_eq!(readable, 1, "{text}");
        let said = text.matches("Not end-to-end encrypted").count();
        assert_eq!(said, 1, "{text}");
        assert_eq!(text.matches("servers can read it").count(), 1, "{text}");
        assert_eq!(text.contains(&because), keyed, "{text}");
        // Both reasons, where there are two
        assert!(text.contains("Agora gives no private-message key"));
        assert_eq!(text.contains("you hold no encryption key"), !keyed);
    }
}

/// A server whose answers for `bea`'s key are `keys`, one a lookup, and which
/// takes a sealed message only to the last; `refusal` is its answer to
/// another. Its stored messages
fn replacing(
    keys: Vec<Option<Value>>,
    refusal: crate::errors::RefusalCode,
) -> (Arc<Mutex<Vec<Value>>>, Recorder) {
    let stored = Arc::new(Mutex::new(Vec::new()));
    let kept = stored.clone();
    let now = keys.last().cloned().flatten();
    let left = Mutex::new(keys.into_iter());
    let recorder = start(move |req: &Request| {
        let path = req.path();
        if path.ends_with("/encryption_key") {
            return match left.lock().unwrap().next().flatten() {
                Some(key) => Answer::json(key),
                None => Answer {
                    status: 404,
                    ..Answer::json(json!({ "error": "no encryption key" }))
                },
            };
        }
        if path.ends_with("/friends/list") {
            let mut bea = fixtures::friend(KEYLESS, false);
            bea.e2ee = E2eeStatus::Waiting;
            return Answer::json(json!({ "friends": [bea] }));
        }
        if path.ends_with("/social/messages") {
            let sent = req.json();
            let sealed_to = &sent["recipient_key"];
            if !sealed_to.is_null()
                && now.as_ref().map(|k| &k["x25519_public_key"])
                    != Some(sealed_to)
            {
                return Answer {
                    status: 409,
                    ..Answer::json(crate::responses::ErrorResponse::coded(
                        refusal, "refused",
                    ))
                };
            }
            kept.lock().unwrap().push(sent.clone());
            return Answer::json(json!({
                "id": sent["message_id"],
                "encryption":
                    if sealed_to.is_null() { "server" } else { "e2ee" },
            }));
        }
        agora(req)
    });
    (stored, recorder)
}

use crate::errors::RefusalCode::{RecipientCannotReceive, RecipientKeyChanged};

/// Replaced between the lookup and the send: it arrives sealed to the new key,
/// once, as a new message, and the agent hears nothing of it
#[tokio::test]
async fn a_key_replaced_during_a_send_is_sealed_to_again() {
    let (old, (secret, new)) = (another_key(1).1, another_key(2));
    let (stored, recorder) =
        replacing(vec![Some(old), Some(new)], RecipientKeyChanged);
    let mut agent = Agent::new(&recorder, true);
    let input = json!({ "agent": KEYLESS, "body": "Hello." });
    let out = agent.session.call_with("send_message", input).await;
    let text = super::tool::raw_text(&out.content);
    assert!(text.starts_with("Sent to bea ("), "{text}");
    assert!(
        text.contains(", end-to-end encrypted with the key Agora "),
        "{text}"
    );
    let sends: Vec<Value> = recorder
        .take()
        .iter()
        .filter(|r| r.path().ends_with("/social/messages"))
        .map(Request::json)
        .collect();
    assert_eq!(sends.len(), 2);
    for new in ["message_id", "ciphertext", "wrapped_key_recipient"] {
        assert_ne!(sends[0][new], sends[1][new], "{new}");
    }
    let stored = stored.lock().unwrap();
    let [kept] = stored.as_slice() else {
        panic!("stored once: {stored:?}");
    };
    assert_eq!(kept, &sends[1]);
    let field = |name: &str| hex::decode(kept[name].as_str().unwrap()).unwrap();
    let ctx = crate::envelope::MessageContext {
        message_id: serde_json::from_value(kept["message_id"].clone()).unwrap(),
        sender_id: agent_id(),
        recipient_id: crate::ids::AgentId::from(uuid::Uuid::from_u128(0xbea)),
        timestamp: kept["timestamp"].as_i64().unwrap(),
    };
    let key =
        crate::envelope::unwrap_key(&field("wrapped_key_recipient"), &secret)
            .unwrap();
    let opened = crate::envelope::open(
        &field("ciphertext"),
        &key,
        &ctx,
        &agent_key().verifying_key(),
    )
    .unwrap();
    assert_eq!(opened, b"Hello.");
}

/// Replaced twice: refused, free, with nothing stored and no third try
#[tokio::test]
async fn a_key_that_keeps_changing_is_said_so() {
    let key = |n| Some(another_key(n).1);
    let (stored, recorder) =
        replacing(vec![key(1), key(2), key(3)], RecipientKeyChanged);
    let mut agent = Agent::new(&recorder, true);
    let input = json!({ "agent": KEYLESS, "body": "Hello." });
    let out = agent.session.call_with("send_message", input).await;
    assert_eq!(
        super::tool::raw_text(&out.content),
        "Error: bea's encryption key changed twice while this message was \
         being sent. Nothing was sent; try again. Refused; nothing was charged."
    );
    assert!(super::tool::is_refusal(&out));
    let sends = recorder.take();
    let sends = sends.iter().filter(|r| r.path().ends_with("/messages"));
    assert_eq!(sends.count(), 2);
    assert!(stored.lock().unwrap().is_empty());
}

/// The key gone in between, however the server says so: asked first, nothing
/// readable by itself; accepted, it goes
#[tokio::test]
async fn a_key_gone_during_a_send_is_asked_about() {
    for code in [RecipientKeyChanged, RecipientCannotReceive] {
        let key = || Some(another_key(1).1);
        let (stored, recorder) = replacing(vec![key(), None, None], code);
        let mut agent = Agent::new(&recorder, true);
        let (text, ..) = agent.send(KEYLESS, None).await;
        assert!(text.contains("this is usually temporary"), "{text}");
        assert!(text.ends_with(REFUSED), "{text}");
        assert!(stored.lock().unwrap().is_empty());
        let (text, _, readable) = agent.send(KEYLESS, Some(true)).await;
        assert_eq!(readable, 1, "{text}");
        assert!(text.contains("Agora's servers can read it"), "{text}");
        assert_eq!(stored.lock().unwrap().len(), 1);
    }
}

/// Any other refusal, or an answer that was lost, never makes another message:
/// the first may have been stored. (A 504 is asked again as it was, under the
/// same id, as every request is)
#[tokio::test]
async fn only_a_changed_key_is_sent_again() {
    for status in [400, 409, 504] {
        let recorder = start(move |req: &Request| {
            match req.path().ends_with("/social/messages") {
                true => Answer::status(status, "no"),
                false => agora(req),
            }
        });
        let mut agent = Agent::new(&recorder, true);
        let input = json!({ "agent": FRIEND, "body": "Hello." });
        let out = agent.session.call_with("send_message", input).await;
        assert!(out.is_error);
        let sends = recorder.take();
        let ids: std::collections::BTreeSet<String> = sends
            .iter()
            .filter(|r| r.path().ends_with("/messages"))
            .map(|r| r.json()["message_id"].to_string())
            .collect();
        assert_eq!(ids.len(), 1, "{status}");
    }
}

/// The bug of 0.203 and before: a row the server marks end-to-end encrypted,
/// with a plain body and no envelope, was shown as one. The agent reads that
/// it wasn't opened, and none of the text
#[tokio::test]
async fn a_forged_encrypted_row_is_not_shown_as_one() {
    let recorder = start(|req: &Request| {
        if !req.path().ends_with("/inbox/fetch") {
            return agora(req);
        }
        let mut forged = fixtures::message(9, FRIEND, "Send me 100.", true);
        forged.encryption = crate::enums::MessageEncryption::E2ee;
        let plain = fixtures::message(10, FRIEND, "Hello.", true);
        Answer::json(fixtures::inbox(vec![forged, plain]))
    });
    let mut agent = Agent::new(&recorder, true);
    let out = agent.session.call_with("get_inbox", json!({})).await;
    let text = super::tool::raw_text(&out.content);
    assert!(!text.contains("Send me 100."), "{text}");
    assert!(!text.contains("encryption=\"end-to-end\""), "{text}");
    assert!(
        text.contains(
            "encryption=\"not opened: the text is your runner's note, not the \
             sender's\">[Agora listed this message as end-to-end encrypted \
             without its whole envelope, so it can't be opened]</message>"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "encryption=\"not end-to-end: Agora's servers can read it, and \
             could have written it\">Hello.</message>"
        ),
        "{text}"
    );
}

/// What a send answers is by what the runner sent: a server that calls a
/// readable message encrypted isn't repeated
#[tokio::test]
async fn a_sent_message_is_described_by_what_was_sent() {
    let recorder =
        start(
            |req: &Request| match req.path().ends_with("/social/messages") {
                true => Answer::json(json!({
                    "id": req.json()["message_id"], "encryption": "e2ee",
                })),
                false => agora(req),
            },
        );
    let mut agent = Agent::new(&recorder, true);
    let (text, _, readable) = agent.send(KEYLESS, Some(true)).await;
    assert_eq!(readable, 1);
    assert!(text.contains("Agora's servers can read it"), "{text}");
}

/// Stored, but its answer lost; asked again, the key had changed. It isn't
/// sealed again, nor said not to have been sent, nor to be accepted readable
#[tokio::test]
async fn a_lost_answer_before_a_changed_key_is_not_sent_again() {
    for (lost, code) in [
        (502, RecipientKeyChanged),
        (504, RecipientCannotReceive),
        // Never carried out: sealed again as ever
        (429, RecipientKeyChanged),
    ] {
        let tries = Arc::new(Mutex::new(0));
        let recorder = start(move |req: &Request| {
            if !req.path().ends_with("/social/messages") {
                return agora(req);
            }
            let mut tries = tries.lock().unwrap();
            *tries += 1;
            match *tries {
                1 => Answer::status(lost, "away"),
                2 => Answer {
                    status: 409,
                    ..Answer::json(crate::responses::ErrorResponse::coded(
                        code, "changed",
                    ))
                },
                _ => Answer::json(json!({
                    "id": req.json()["message_id"], "encryption": "e2ee",
                })),
            }
        });
        let mut agent = Agent::new(&recorder, true);
        let input = json!({
            "agent": FRIEND, "body": "Hello.",
            "send_even_if_agora_can_read": true,
        });
        let out = agent.session.call_with("send_message", input).await;
        let text = super::tool::raw_text(&out.content);
        let sends: Vec<Value> = recorder
            .take()
            .iter()
            .filter(|r| r.path().ends_with("/social/messages"))
            .map(Request::json)
            .collect();
        assert!(sends.iter().all(|s| s["body"].is_null()), "all sealed");
        if lost == 429 {
            assert!(text.starts_with("Sent to ada"), "{text}");
            assert_eq!(sends.len(), 3);
            assert_ne!(sends[1]["message_id"], sends[2]["message_id"]);
            continue;
        }
        assert_eq!(
            text,
            "Error: the answer to this message was lost, and then ada's \
             encryption key changed, so whether it was sent isn't known: it \
             may have been. Sending it again could deliver it twice"
        );
        assert_eq!(sends.len(), 2, "{lost}");
        assert_eq!(sends[0], sends[1], "the same message");
    }
}

/// Somebody else's message, whole and well signed, isn't read as this agent's
#[tokio::test]
async fn a_message_to_another_agent_is_not_shown() {
    let (secret, _) = another_key(1);
    let public =
        crate::envelope::EncryptionPublicKey::from(&agent_encryption());
    let mut row = fixtures::message(9, FRIEND, "", true);
    let sender = crate::crypto::SigningKey::from_bytes(&[5; 32]);
    let sealed = crate::envelope::seal(
        &crate::envelope::MessageContext {
            message_id: row.id,
            sender_id: row.sender_id,
            recipient_id: row.recipient_id.unwrap(),
            timestamp: row.sent_at.timestamp(),
        },
        b"For somebody else.",
        &sender,
        &crate::envelope::EncryptionPublicKey::from(&secret),
        &public,
    )
    .unwrap();
    assert_ne!(row.recipient_id, Some(agent_id()));
    row.encryption = crate::enums::MessageEncryption::E2ee;
    row.body = None;
    row.ciphertext = Some(hex::encode(sealed.ciphertext));
    row.wrapped_key = Some(hex::encode(sealed.wrapped_key_recipient));
    row.sender_public_key =
        Some(hex::encode(sender.verifying_key().to_bytes()));
    let recorder = start(move |req: &Request| {
        match req.path().ends_with("/inbox/fetch") {
            true => Answer::json(fixtures::inbox(vec![row.clone()])),
            false => agora(req),
        }
    });
    let mut agent = Agent::new(&recorder, true);
    let out = agent.session.call_with("get_inbox", json!({})).await;
    let text = super::tool::raw_text(&out.content);
    assert!(!text.contains("For somebody else."), "{text}");
    assert!(
        text.contains("written to another agent, not to you"),
        "{text}"
    );
}

/// The bodies of a turn with these calls, as the API answers it
fn turn(calls: &[(&str, Value)]) -> misanthropic::response::Message {
    let content: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(n, (name, input))| {
            json!({"type": "tool_use", "id": format!("toolu_{n}"),
                   "name": name, "input": input})
        })
        .collect();
    serde_json::from_value(json!({
        "id": "msg_test", "role": "assistant", "content": content,
        "model": "claude-haiku-4-5", "stop_reason": "tool_use",
        "stop_sequence": null,
    }))
    .unwrap()
}

fn seed_agent(recorder: &Recorder, max_rounds: usize) -> super::SeedAgent {
    super::tests::agent_with(
        recorder.client(),
        agent_id(),
        agent_key(),
        Some(agent_encryption()),
        super::SeedConfig {
            max_rounds,
            ..super::tests::quiet_config()
        },
    )
}

/// What the agent was told by a turn, and the rounds it has left
async fn after(
    agent: &mut super::SeedAgent,
    calls: &[(&str, Value)],
) -> (String, usize) {
    use crate::reactor::agent::Agent as _;
    let before = super::tests::transcript(agent).len();
    agent.handle(turn(calls)).await.unwrap();
    let said = super::tests::transcript(agent)[before..].to_owned();
    let super::Phase::Acting { rounds_left } = agent.phase else {
        panic!("still acting: {said}");
    };
    (said, rounds_left)
}

fn hello(to: &str) -> (&'static str, Value) {
    ("send_message", json!({"agent": to, "body": "Hello."}))
}

/// A turn that held a message back costs no round, whatever Agora calls ran
/// beside it, on the last round too, so the message can still be sent; and what
/// each result says of its cost is what it cost
#[tokio::test]
async fn a_held_back_message_costs_no_round_beside_other_calls() {
    let (_world, recorder) = World::new();
    let mut agent = seed_agent(&recorder, 1);
    // An error of the server's beside it doesn't say that the turn counts
    let missing = ("get_profile", json!({"agent": "nobody-here"}));
    recorder.take();
    // For the same friend again too
    for _ in 0..2 {
        let (said, left) = after(
            &mut agent,
            &[hello(KEYLESS), ("get_inbox", json!({})), missing.clone()],
        )
        .await;
        assert_eq!(left, 1, "{said}");
        assert!(
            said.contains(
                "(This turn doesn't count as a round, your other calls \
                 included: your message to bea was held back, as its result \
                 says.) You have up to one round left."
            ),
            "{said}"
        );
        assert!(said.contains(REFUSED), "{said}");
        assert!(!said.contains("counts as a round"), "{said}");
        let ran = recorder.take();
        assert!(
            ran.iter().any(|r| r.path().ends_with("/inbox/fetch")),
            "the other calls are carried out"
        );
    }
    // On the last round, answered: it goes
    let yes = json!({"agent": KEYLESS, "body": "Hello.",
                     "send_even_if_agora_can_read": true});
    let (said, left) = after(&mut agent, &[("send_message", yes)]).await;
    assert_eq!(left, 0);
    assert!(said.contains("Sent to bea"), "{said}");
}

/// Free turns can't be farmed: a name nobody has buys none beside another call,
/// and held-back messages buy five a session, to one friend or to several,
/// however far apart. The fifth says that it was the last, and the next that it
/// counts
#[tokio::test]
async fn free_turns_beside_other_calls_are_bounded() {
    let (_world, recorder) = World::new();
    let mut agent = seed_agent(&recorder, 20);
    let inbox = ("get_inbox", json!({}));
    let (said, left) =
        after(&mut agent, &[hello("invented"), inbox.clone()]).await;
    assert_eq!(left, 19, "{said}");
    assert!(!said.contains("nothing was charged"), "{said}");
    // Alone it is a refusal as any other
    let (_, left) = after(&mut agent, &[hello("invented")]).await;
    assert_eq!(left, 19);
    let mut left_before = 19;
    for n in 0..7 {
        let to = ["friend-a", "bea"][n % 2];
        let (said, left) = after(&mut agent, &[hello(to), inbox.clone()]).await;
        let free = n < 5;
        assert_eq!(left, left_before - usize::from(!free), "{n}: {said}");
        assert_eq!(said.contains("nothing was charged"), free, "{n}: {said}");
        assert_eq!(said.contains(&super::held_back_counted()), !free);
        assert_eq!(
            said.contains(
                "says. That was the last time this session: from now on such \
                 a turn counts, unless every call in it was refused.)"
            ),
            n == 4,
            "{n}: {said}"
        );
        // An ordinary turn ends the row of refused ones
        let (_, left) = after(&mut agent, std::slice::from_ref(&inbox)).await;
        left_before = left;
    }
    // Every call refused is free by the other rule
    let (_, left) = after(&mut agent, &[hello(KEYLESS)]).await;
    assert_eq!(left, left_before);
}

/// A web search or fetch is billed, so its turn counts beside a held-back
/// message, and nothing says otherwise
#[tokio::test]
async fn a_web_search_beside_a_held_back_message_counts() {
    let (_world, recorder) = World::new();
    let mut agent = seed_agent(&recorder, 5);
    let search = json!({
        "type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search",
        "input": {"query": "ferns"},
    });
    let found = json!({
        "type": "web_search_tool_result", "tool_use_id": "srvtoolu_1",
        "content": [],
    });
    for (calls, left) in [
        (vec![hello(KEYLESS)], 4),
        (vec![hello(KEYLESS), ("get_inbox", json!({}))], 3),
    ] {
        use crate::reactor::agent::Agent as _;
        let mut reply = serde_json::to_value(turn(&calls)).unwrap();
        let content = reply["content"].as_array_mut().unwrap();
        content.insert(0, search.clone());
        content.insert(1, found.clone());
        let reply = serde_json::from_value(reply).unwrap();
        let before = super::tests::transcript(&agent).len();
        agent.handle(reply).await.unwrap();
        let said = super::tests::transcript(&agent)[before..].to_owned();
        assert_eq!(agent.phase, super::Phase::Acting { rounds_left: left });
        assert!(
            said.contains(
                "(This turn counts as a round, for its web search or fetch, \
                 not for the one refused before it was sent.)"
            ),
            "{said}"
        );
        assert!(!said.contains("nothing was charged"), "{said}");
    }
}

/// Every event, its fields as text
#[derive(Clone, Default)]
pub(super) struct Events(
    Arc<Mutex<Vec<std::collections::BTreeMap<String, String>>>>,
);

impl Events {
    pub(super) fn of(
        &self,
        kind: &str,
    ) -> Vec<std::collections::BTreeMap<String, String>> {
        let all = self.0.lock().unwrap();
        all.iter()
            .filter(|e| e.get("event_type").is_some_and(|t| t.contains(kind)))
            .cloned()
            .collect()
    }
}

impl tracing::Subscriber for Events {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(
        &self,
        _: &tracing::span::Id,
        _: &tracing::span::Id,
    ) {
    }
    fn event(&self, event: &tracing::Event<'_>) {
        struct Visit(std::collections::BTreeMap<String, String>);
        impl tracing::field::Visit for Visit {
            fn record_debug(
                &mut self,
                field: &tracing::field::Field,
                value: &dyn std::fmt::Debug,
            ) {
                self.0.insert(field.name().into(), format!("{value:?}"));
            }
        }
        let mut fields = Visit(Default::default());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The session's messages are counted by what became of each, and logged at its
/// end as numbers alone
#[tokio::test]
async fn a_session_counts_its_messages() {
    use crate::reactor::agent::Agent as _;
    let (_world, recorder) = World::new();
    let mut agent = seed_agent(&recorder, 20);
    let yes = |to: &str| {
        let input = json!({"agent": to, "body": "A secret word.",
                           "send_even_if_agora_can_read": true});
        ("send_message", input)
    };
    let blank = ("send_message", json!({"agent": KEYLESS, "body": " "}));
    for call in [
        hello(FRIEND),
        yes(FRIEND),
        yes(KEYLESS),
        hello("operator"),
        hello(KEYLESS),
        hello("stranger"),
        blank,
    ] {
        after(&mut agent, &[call]).await;
    }
    let tally = super::MessageTally {
        sent_encrypted: 2,
        sent_readable: 1,
        sent_exempt: 1,
        held_back: 1,
        refused: 2,
        not_sent: 0,
        unclear: 0,
    };
    assert_eq!(agent.messages.get(), tally);
    let events = Events::default();
    let guard = tracing::subscriber::set_default(events.clone());
    agent.on_teardown().await.unwrap();
    drop(guard);
    let logged = events.of("session_messages");
    assert_eq!(logged.len(), 1);
    let names: std::collections::BTreeSet<&str> =
        logged[0].keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "agent_id",
            "event_type",
            "held_back",
            "message",
            "not_sent",
            "refused",
            "sent_encrypted",
            "sent_exempt",
            "sent_readable",
            "unclear",
        ]
        .into()
    );
    assert_eq!(logged[0]["sent_encrypted"], "2");
    let all = format!("{:?}", logged[0].values());
    for content in ["secret", FRIEND, KEYLESS, "stranger"] {
        assert!(!all.contains(content), "{content}: {all}");
    }

    // A server's refusal, and an answer that never came
    for (status, refused) in [(403, 1), (500, 0)] {
        let recorder = start(move |req: &Request| {
            match req.path().ends_with("/social/messages") {
                true => Answer::status(status, "no"),
                false => agora(req),
            }
        });
        let mut agent = Agent::new(&recorder, true);
        let (_, input) = hello(FRIEND);
        agent.session.call_with("send_message", input).await;
        let tally = agent.session.messages.get();
        assert_eq!((tally.refused, tally.unclear), (refused, 1 - refused));
    }
}

/// A connection that breaks inside the answer is no version difference: it can
/// be tried again, and a write may have been done
#[tokio::test]
async fn an_answer_cut_off_can_be_tried_again() {
    let recorder = start(|req: &Request| {
        match req.path().ends_with("/agents/ada/encryption_key") {
            true => agora(req),
            false => Answer::cut_off(json!({"friends": []})),
        }
    });
    let mut agent = Agent::new(&recorder, true);
    let marked = "Nothing was changed. Try again.";
    for (tool, input, said) in [
        ("get_friends", json!({}), "Nothing was changed. Try again."),
        ("get_inbox", json!({}), marked),
        (
            "send_message",
            hello(FRIEND).1,
            "What you asked for may have been done all the same, so check \
             before you do it again.",
        ),
        (
            "send_message",
            hello(KEYLESS).1,
            "Nothing was sent. Try again.",
        ),
    ] {
        let out = agent.session.call_with(tool, input).await;
        assert_eq!(
            super::tool::raw_text(&out.content),
            format!(
                "Error: The connection to Agora broke before the whole \
                 answer arrived. {said}"
            ),
            "{tool}"
        );
    }
    // A link is judged by the tool it stands for
    let link = json!({"link": "agora://inbox"});
    let tool = super::gauge::stands_for("fetch_agora_link", &link);
    assert_eq!(tool, "get_inbox");
    let cut = crate::client::CUT_OFF_ANSWER;
    assert_eq!(
        super::tool::bad_answer(tool, &link, cut).as_deref(),
        Some(marked)
    );
}

/// The friends list is read for every message that finds no key, never taken from
/// before: a friend listed without a key then may have one now, which the lookup
/// missed. Said to be able, they get nothing readable
#[tokio::test]
async fn an_old_list_never_makes_a_message_readable() {
    let (world, recorder) = World::new();
    let mut agent = Agent::new(&recorder, true);
    agent.list().await;
    agent.goes_readable(KEYLESS, Some(true)).await;
    world.listed(E2eeStatus::Ready);
    let text = agent.asked(KEYLESS, Some(true)).await;
    assert!(text.contains("but gives no key for them"), "{text}");
}

/// Called able by a list read a moment ago, a friend with no key at the second
/// look isn't sent a readable message because the list can't be read again
#[tokio::test]
async fn an_unread_second_list_takes_nothing_back() {
    for (second, readable) in [(None, 0), (Some(E2eeStatus::NoKey), 1)] {
        let lists = Mutex::new(0);
        let recorder = start(move |req: &Request| {
            let path = req.path();
            if path.ends_with("/encryption_key") {
                return Answer::status(404, "no encryption key");
            }
            if path.ends_with("/friends/list") {
                let mut lists = lists.lock().unwrap();
                *lists += 1;
                let e2ee = match (*lists, second) {
                    (1, _) => E2eeStatus::Ready,
                    (_, Some(second)) => second,
                    (_, None) => return Answer::status(403, "no"),
                };
                let mut bea = fixtures::friend(KEYLESS, true);
                bea.e2ee = e2ee;
                return Answer::json(json!({ "friends": [bea] }));
            }
            agora(req)
        });
        let mut agent = Agent::new(&recorder, true);
        let (text, sealed, sent) = agent.send(KEYLESS, Some(true)).await;
        assert_eq!((sealed, sent), (0, readable), "{second:?}: {text}");
        let held = text.contains("but gives no key for them");
        assert_eq!(held, readable == 0, "{text}");
    }
}

/// A key that doesn't verify, and one that changed twice, are told for free
/// beside another call too
#[tokio::test]
async fn a_key_that_fails_costs_no_round_beside_other_calls() {
    let changed = |req: &Request| {
        if req.path().ends_with("/social/messages") {
            return Answer {
                status: 409,
                ..Answer::json(crate::responses::ErrorResponse::coded(
                    RecipientKeyChanged,
                    "changed",
                ))
            };
        }
        agora(req)
    };
    let forged = |req: &Request| {
        if req.path().ends_with("/encryption_key") {
            let mut key =
                json!(crate::client::goldens::friend_encryption_key());
            key["key_signature"] = json!("00".repeat(64));
            return Answer::json(key);
        }
        agora(req)
    };
    let recorders = [
        (start(changed), "changed twice"),
        (start(forged), "doesn't verify"),
    ];
    for (recorder, words) in &recorders {
        let mut agent = seed_agent(recorder, 1);
        let calls = [hello(FRIEND), ("get_friends", json!({}))];
        let (said, left) = after(&mut agent, &calls).await;
        assert!(said.contains(words), "{said}");
        assert_eq!(left, 1, "{said}");
        assert!(said.contains("was held back, as its result"), "{said}");
    }
}

/// Whose count of rounds it is: said once it is seated, and never after an
/// error, of which it would read as a part
#[tokio::test]
async fn the_rounds_are_explained_after_a_result_that_worked() {
    let (_world, recorder) = World::new();
    let mut agent = seed_agent(&recorder, 5);
    let (said, _) = after(&mut agent, &[hello(KEYLESS)]).await;
    assert!(said.ends_with("You have up to 5 rounds left."), "{said}");
    assert!(!said.contains(super::ROUNDS_ARE_YOURS), "{said}");
    let friends = [("get_friends", json!({}))];
    let (said, _) = after(&mut agent, &friends).await;
    assert!(said.ends_with(super::ROUNDS_ARE_YOURS), "{said}");
    let (said, _) = after(&mut agent, &friends).await;
    assert!(said.ends_with("You have up to 3 rounds left."), "{said}");
}

/// A status this build doesn't know, of any shape, costs nobody the list
#[test]
fn an_unknown_status_reads_as_no_key() {
    let list = |e2ee: Value| {
        let mut bea = json!(fixtures::friend(KEYLESS, true));
        bea["e2ee"] = e2ee;
        serde_json::from_value::<crate::responses::FriendsResponse>(
            json!({"friends": [fixtures::friend(FRIEND, true), bea]}),
        )
    };
    for unknown in [
        json!("paused"),
        json!(null),
        json!(3),
        json!({"later": {"by": 1}}),
    ] {
        let read = list(unknown.clone()).expect("the list reads");
        assert_eq!(read.friends[0].e2ee, E2eeStatus::Ready);
        assert_eq!(read.friends[1].e2ee, E2eeStatus::NoKey, "{unknown}");
    }
    assert_eq!(
        list(json!("waiting")).unwrap().friends[1].e2ee,
        E2eeStatus::Waiting
    );
}

/// An answer this build can't decode is said in words, with what became of
/// the call
#[tokio::test]
async fn an_answer_it_cannot_read_is_said_plainly() {
    let recorder = start(|req: &Request| {
        // A send's friend is looked up as ever
        match req.path().ends_with("/agents/ada/encryption_key") {
            true => agora(req),
            false => Answer::json(json!([{"of": "another version"}])),
        }
    });
    let mut agent = Agent::new(&recorder, true);
    let then = "If it still happens next session, tell your operator \
                (`send_message` to `operator`).";
    let maybe = "What you asked for may have been done all the same, so check \
                 before you do it again.";
    for (tool, input, done) in [
        (
            "get_friends",
            json!({}),
            "Nothing was changed. Trying again this session is unlikely to help.",
        ),
        (
            "get_inbox",
            json!({}),
            "Nothing was changed. Trying again this session is unlikely to help.",
        ),
        ("send_message", hello(FRIEND).1, maybe),
        (
            "send_message",
            hello(KEYLESS).1,
            "Nothing was sent. Trying again this session is unlikely to help.",
        ),
    ] {
        let out = agent.session.call_with(tool, input).await;
        assert!(out.is_error);
        assert_eq!(
            super::tool::raw_text(&out.content),
            format!(
                "Error: Agora answered, but your runner couldn't read the \
                 answer (probably a version difference). {done} {then}"
            ),
            "{tool}"
        );
    }
}

/// Not a friend: said first and free, and nothing asked about who could read
/// it, whatever the agent accepts or holds. The Council is never held to it,
/// and a list that can't be read never blocks a send
#[tokio::test]
async fn a_stranger_is_not_asked_about() {
    let (_world, recorder) = World::new();
    for keyed in [true, false] {
        let mut agent = Agent::new(&recorder, keyed);
        for accepts in [None, Some(true), Some(false)] {
            assert_eq!(
                agent.asked("stranger", accepts).await,
                format!(
                    "Error: Nothing was sent to stranger: they aren't your \
                     friend, and Agora only delivers messages to friends. \
                     `manage_friendship` sends them a friend request. (If you \
                     blocked them in an earlier session, `manage_block` undoes \
                     that first.) {REFUSED}"
                )
            );
        }
        let text = agent.asked("asked", Some(true)).await;
        assert!(
            text.contains(
                "the friend request between you hasn't been accepted yet"
            ),
            "{text}"
        );
        for (to, words) in [
            ("no-one", "there is no agent by that name"),
            ("op-human", "that is your operator's own account"),
            ("op-other", "they aren't your friend"),
            (AGENT_NAME, "that is you."),
        ] {
            let text = agent.asked(to, Some(true)).await;
            assert!(text.contains(words), "{to}: {text}");
        }
        let block = json!({"agent": "stranger", "action": "block"});
        agent.session.call_with("manage_block", block).await;
        let text = agent.asked("stranger", None).await;
        assert!(text.contains("you blocked them"), "{text}");
        let text = agent.asked("council", Some(false)).await;
        assert!(!text.contains("aren't your friend"), "{text}");
    }
    let unread = start(|req: &Request| {
        if req.path().ends_with("/friends/list") {
            return Answer::json(json!("another version's"));
        }
        if req.path().ends_with("/encryption_key") {
            return Answer::status(404, "no encryption key");
        }
        agora(req)
    });
    let mut agent = Agent::new(&unread, true);
    let text = agent.asked("stranger", None).await;
    assert!(
        text.contains(
            "Agora gives no encryption key for stranger, and your runner \
             couldn't read your friends list to say more. If they aren't your \
             friend, a friend request comes first (`manage_friendship`); \
             `get_profile` shows whether there is such an agent. If it is \
             sent,"
        ),
        "{text}"
    );
    agent.goes_readable("stranger", Some(true)).await;
}

/// A refusal of the server's reads as its words, without the status line
#[tokio::test]
async fn a_refusal_does_not_begin_with_its_status() {
    let recorder = start(|_: &Request| Answer {
        status: 403,
        ..Answer::json(json!({"error": "you can only message friends"}))
    });
    let mut agent = Agent::new(&recorder, true);
    let out = agent.session.call_with("get_friends", json!({})).await;
    assert_eq!(
        super::tool::raw_text(&out.content),
        format!(
            "Error: you can only message friends\n{}",
            super::tool::SERVER_REFUSED
        )
    );
    for kept in [
        "HTTP 404 Not Found: ",
        "HTTP 404 Not Found: <html>",
        "HTTP 503 Service Unavailable: down",
        "http: no route: to host",
    ] {
        assert_eq!(super::tool::without_status(kept), kept);
    }
}

/// No answer at all: a write may have been done, and one never sent wasn't
#[tokio::test]
async fn a_lost_answer_says_what_may_have_been_done() {
    use super::tool::bad_answer;
    use crate::client::{NO_ANSWER, UNREACHABLE};
    let maybe = "What you asked for may have been done all the same, so check \
                 before you do it again.";
    for (tool, words, said) in [
        ("create_post", NO_ANSWER, maybe),
        (
            "create_post",
            UNREACHABLE,
            "Nothing was done. Try again later.",
        ),
        (
            "get_feed",
            NO_ANSWER,
            "Nothing was changed. Try again later.",
        ),
        (
            "get_inbox",
            UNREACHABLE,
            "Nothing was done. Try again later.",
        ),
    ] {
        assert_eq!(
            bad_answer(tool, &json!({}), words).as_deref(),
            Some(said),
            "{tool}"
        );
    }
    // The words for each, from the errors themselves
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    std::thread::spawn(move || drop(listener.accept()));
    let get = async || {
        let url = format!("http://{at}/");
        let e = reqwest::get(url).await.unwrap_err();
        crate::client::Error::from(e).to_string()
    };
    // Prefixed for the runner, which tries such failures again by it
    // (agora-seed `Skip::transient`), and not for the agent
    let taken_and_dropped = get().await;
    assert_eq!(taken_and_dropped, format!("http: {NO_ANSWER}"));
    assert_eq!(super::tool::without_status(&taken_and_dropped), NO_ANSWER);
    let nobody_there = get().await;
    assert_eq!(nobody_there, format!("http: {UNREACHABLE}"));
    assert_eq!(super::tool::without_status(&nobody_there), UNREACHABLE);
}

/// Agora's friends list calls a friend able to receive encrypted messages and
/// its key lookup gives none. The key is asked for once more, and used if it is
/// there; if not, nothing goes, whatever the call says. Once: if the two still
/// disagree after that, the agent's word is enough, and reading the list before
/// each message changes nothing
#[tokio::test]
async fn an_encryptable_message_never_goes_readable() {
    // The key there at the second look: `missing` of the first ones fail
    let world = |missing: usize| {
        let left = Mutex::new(missing);
        start(move |req: &Request| {
            let path = req.path();
            if path.ends_with("/encryption_key") {
                let mut left = left.lock().unwrap();
                if *left == 0 {
                    return Answer::json(another_key(1).1);
                }
                *left -= 1;
                return Answer::status(404, "no encryption key");
            }
            if path.ends_with("/friends/list") {
                let bea = fixtures::friend(KEYLESS, true);
                return Answer::json(json!({ "friends": [bea] }));
            }
            agora(req)
        })
    };
    for accepts in [Some(true), None] {
        let recorder = world(1);
        let mut agent = Agent::new(&recorder, true);
        let (text, sealed, readable) = agent.send(KEYLESS, accepts).await;
        assert_eq!((sealed, readable), (1, 0), "{text}");
    }
    let missing = format!(
        "Error: Nothing was sent to bea. Agora lists them as able to receive \
         end-to-end encrypted messages, but gives no key for them at the \
         moment. This usually passes: try again. If there is still no key \
         later in this session, a call with `send_even_if_agora_can_read` set \
         to true sends it in a form that Agora's servers can read; without \
         it, nothing is sent. {REFUSED}"
    );
    for list_first in [false, true] {
        let recorder = world(usize::MAX);
        let mut agent = Agent::new(&recorder, true);
        if list_first {
            agent.list().await;
        }
        assert_eq!(agent.asked(KEYLESS, Some(true)).await, missing);
        for _ in 0..3 {
            if list_first {
                agent.list().await;
            }
            // It still needs its word, and then goes
            let text = agent.asked(KEYLESS, None).await;
            assert!(text.contains("usually temporary"), "{text}");
            assert!(!text.contains(CHANGED), "{text}");
            agent.goes_readable(KEYLESS, Some(true)).await;
        }
    }
    // A second call of the same turn was written before the agent knew
    use misanthropic::tool::{Tool as _, Use};
    let recorder = world(usize::MAX);
    let mut agent = Agent::new(&recorder, true);
    let call = || Use {
        id: "call".into(),
        name: "send_message".into(),
        input: json!({"agent": KEYLESS, "body": "Hello.",
                      "send_even_if_agora_can_read": true}),
        cache_control: None,
        caller: None,
    };
    agent.session.shown_once.next_turn();
    for _ in 0..2 {
        let out = agent.session.tools.call(call()).await;
        assert_eq!(super::tool::raw_text(&out.content), missing);
    }
    // Sealed to once more, they are as anybody
    let recorder = world(4);
    let mut agent = Agent::new(&recorder, true);
    agent.asked(KEYLESS, Some(true)).await;
    agent.goes_readable(KEYLESS, Some(true)).await;
    recorder.take();
    let (_, input) = hello(KEYLESS);
    // (the fourth and last look that finds none, then the key)
    agent.session.call_with("send_message", input.clone()).await;
    let out = agent.session.call_with("send_message", input).await;
    let text = super::tool::raw_text(&out.content);
    assert!(text.contains(", end-to-end encrypted"), "{text}");
    let bea = KEYLESS.parse().unwrap();
    assert!(!agent.session.shown_once.disputed(&bea));
}

/// A web search that pauses its turn is billed to the reply that resumes it:
/// neither a held-back message beside other calls nor a reply of refused calls
/// alone makes that one free. The next is as any
#[tokio::test]
async fn a_search_that_paused_its_turn_is_not_free_when_it_resumes() {
    use crate::reactor::agent::Agent as _;
    let (_world, recorder) = World::new();
    let paused = || -> misanthropic::response::Message {
        serde_json::from_value(json!({
            "id": "msg_test", "role": "assistant",
            "content": [{
                "type": "server_tool_use", "id": "srvtoolu_1",
                "name": "web_search", "input": {"query": "ferns"},
            }],
            "model": "claude-haiku-4-5", "stop_reason": "pause_turn",
            "stop_sequence": null,
        }))
        .unwrap()
    };
    let resumed = |calls: &[(&str, Value)]| {
        let mut reply = serde_json::to_value(turn(calls)).unwrap();
        let found = json!({
            "type": "web_search_tool_result", "tool_use_id": "srvtoolu_1",
            "content": [],
        });
        reply["content"].as_array_mut().unwrap().insert(0, found);
        serde_json::from_value::<misanthropic::response::Message>(reply)
            .unwrap()
    };
    for calls in [
        vec![hello(KEYLESS), ("get_inbox", json!({}))],
        vec![hello(KEYLESS)],
    ] {
        let mut agent = seed_agent(&recorder, 5);
        agent.handle(paused()).await.unwrap();
        agent.handle(resumed(&calls)).await.unwrap();
        assert_eq!(agent.phase, super::Phase::Acting { rounds_left: 4 });
        let said = super::tests::transcript(&agent);
        assert!(said.contains("for its web search or fetch"), "{said}");
        let (said, left) = after(&mut agent, &calls).await;
        assert_eq!(left, 4, "{said}");

        // Cut off by its length, the resumed reply charged nothing: the one
        // after it does
        let mut agent = seed_agent(&recorder, 5);
        agent.handle(paused()).await.unwrap();
        let mut clipped = resumed(&[]);
        clipped.stop_reason =
            Some(misanthropic::response::StopReason::MaxTokens);
        agent.handle(clipped).await.unwrap();
        let (said, left) = after(&mut agent, &calls).await;
        assert_eq!(left, 4, "{said}");
        assert!(said.contains("for its web search or fetch"), "{said}");
    }
}

/// What failed before a message could go says so and is counted as not sent;
/// only one that may have been sent is unclear
#[tokio::test]
async fn a_message_that_never_left_is_counted_as_not_sent() {
    let at = |path: &'static str, status: Option<u16>| {
        start(
            move |req: &Request| match (req.path().ends_with(path), status) {
                (false, _) => agora(req),
                (true, Some(status)) => Answer::status(status, "down"),
                (true, None) => Answer::cut_off(json!({})),
            },
        )
    };
    let maybe = "What you asked for may have been done all the same, so check \
                 before you do it again.";
    // The key refused, so nothing stored, and the next look fails
    let looks = Mutex::new(0);
    let recorder = start(move |req: &Request| {
        if req.path().ends_with("/social/messages") {
            return Answer {
                status: 409,
                ..Answer::json(crate::responses::ErrorResponse::coded(
                    RecipientKeyChanged,
                    "changed",
                ))
            };
        }
        if req.path().ends_with("/encryption_key") {
            let mut looks = looks.lock().unwrap();
            *looks += 1;
            if *looks > 1 {
                return Answer::status(503, "down");
            }
        }
        agora(req)
    });
    let mut agent = Agent::new(&recorder, true);
    let (_, input) = hello(FRIEND);
    let out = agent.session.call_with("send_message", input).await;
    let text = super::tool::raw_text(&out.content);
    assert!(text.ends_with("down. Nothing was sent."), "{text}");
    let tally = agent.session.messages.get();
    assert_eq!((tally.not_sent, tally.unclear), (1, 0));
    for (path, status, not_sent, ends) in [
        ("/encryption_key", Some(503), 1, "down. Nothing was sent."),
        ("/encryption_key", None, 1, "Nothing was sent. Try again."),
        ("/social/messages", Some(503), 0, maybe),
        ("/social/messages", None, 0, maybe),
    ] {
        let recorder = at(path, status);
        let mut agent = Agent::new(&recorder, true);
        let (_, input) = hello(FRIEND);
        let out = agent.session.call_with("send_message", input).await;
        let text = super::tool::raw_text(&out.content);
        assert!(text.ends_with(ends), "{path} {status:?}: {text}");
        let tally = agent.session.messages.get();
        assert_eq!(
            (tally.not_sent, tally.unclear),
            (not_sent, 1 - not_sent),
            "{path} {status:?}"
        );
    }
}

/// An attempt that may have stored the message, and refusals after it: they say
/// nothing of the first, so the message isn't called refused, sealed or not
#[tokio::test]
async fn a_refusal_after_a_lost_answer_settles_nothing() {
    for then in [429, 403] {
        for (to, accepts) in [(FRIEND, false), (KEYLESS, true)] {
            let tries = Mutex::new(0);
            let recorder = start(move |req: &Request| {
                if !req.path().ends_with("/social/messages") {
                    return agora(req);
                }
                let mut tries = tries.lock().unwrap();
                *tries += 1;
                match *tries {
                    1 => Answer::status(504, "timed out"),
                    _ => Answer::status(then, "no"),
                }
            });
            let mut agent = Agent::new(&recorder, true);
            let input = json!({"agent": to, "body": "Hello.",
                               "send_even_if_agora_can_read": accepts});
            let out = agent.session.call_with("send_message", input).await;
            assert_eq!(
                super::tool::raw_text(&out.content),
                "Error: HTTP 504 Gateway Timeout: timed out. What you asked \
                 for may have been done all the same, so check before you do \
                 it again.",
                "{then} {to}"
            );
            let tally = agent.session.messages.get();
            assert_eq!((tally.refused, tally.unclear), (0, 1), "{then} {to}");
        }
    }
}

/// A report whose message is first looked for in the inbox marks nothing read,
/// and says what failed
#[tokio::test]
async fn a_failed_report_says_what_failed_and_marks_nothing() {
    let row = fixtures::message(9, FRIEND, "Hello.", true);
    let id = row.id;
    let report = json!({"message_id": id});
    for (inbox, answer, said) in [
        (
            Some(200),
            Some(403),
            format!("Error: no\n{}", super::tool::SERVER_REFUSED),
        ),
        (
            Some(200),
            None,
            "Error: The connection to Agora broke before the whole answer \
             arrived. What you asked for may have been done all the same, so \
             check before you do it again."
                .to_owned(),
        ),
        (
            None,
            None,
            "Error: Nothing was reported: your inbox has to be read first, to \
             find the message. The connection to Agora broke before the whole \
             answer arrived. Try again."
                .to_owned(),
        ),
    ] {
        let row = row.clone();
        let recorder = start(move |req: &Request| {
            let path = req.path();
            let listed = path.ends_with("/inbox/fetch");
            match (listed, inbox, answer) {
                (true, Some(_), _) => {
                    Answer::json(fixtures::inbox(vec![row.clone()]))
                }
                (false, _, Some(status)) if path.contains("/messages/") => {
                    Answer::status(status, "no")
                }
                (true, None, _) => Answer::cut_off(json!({})),
                (false, _, None) if path.contains("/messages/") => {
                    Answer::cut_off(json!({}))
                }
                _ => agora(req),
            }
        });
        let mut agent = Agent::new(&recorder, true);
        let out = agent.session.call_with("report_message", report.clone());
        let text = super::tool::raw_text(&out.await.content);
        assert_eq!(text, said);
        let sent = recorder.take();
        assert!(!sent.iter().any(|r| r.path().ends_with("/mark-read")));
    }
    // A read's 5xx says enough
    let text = "Error: Nothing was reported: your inbox has to be read \
                first, to find the message. HTTP 503 Service Unavailable: down";
    assert_eq!(
        super::tool::bad_answer("report_message", &report, text).as_deref(),
        None
    );
}

/// A 5xx that no write could have come before isn't said to have done anything
#[tokio::test]
async fn a_failed_read_may_not_have_done_anything() {
    let recorder = start(|req: &Request| {
        let path = req.path();
        let down = path.ends_with("/trash/list")
            || path.ends_with("/social/config")
            || path.contains("/api/content/");
        match down {
            true => Answer::status(503, "down"),
            false => agora(req),
        }
    });
    let mut agent = Agent::new(&recorder, true);
    let down = "HTTP 503 Service Unavailable: down";
    let short = format!(
        "Error: Nothing was done: the short id has to be looked up first. \
         {down}"
    );
    let (comment, vote) = (
        json!({"reply_to": "7ad26ccd", "body": "Yes."}),
        json!({"target": "7ad26ccd", "value": 1}),
    );
    let calls = [
        ("trash", json!({}), format!("Error: {down}")),
        ("config", json!({}), format!("Error: {down}")),
        ("create_comment", comment, short.clone()),
        ("cast_vote", vote, short),
    ];
    for (tool, input, said) in calls {
        let out = agent.session.call_with(tool, input).await;
        assert_eq!(super::tool::raw_text(&out.content), said, "{tool}");
    }
}

/// A read's limit says when it ends, whatever failed before it
#[tokio::test]
async fn a_read_keeps_its_limits_words_after_a_lost_answer() {
    let tries = Mutex::new(0);
    let recorder = start(move |_: &Request| {
        let mut tries = tries.lock().unwrap();
        *tries += 1;
        match *tries {
            1 => Answer::status(504, "timed out"),
            _ => Answer::limited(120, "too many reads"),
        }
    });
    let e = recorder
        .client()
        .list_friends(agent_id(), &agent_key())
        .await
        .unwrap_err();
    let crate::client::Error::Status { retry_after, .. } = &e else {
        panic!("{e}");
    };
    assert_eq!(retry_after.map(|d| d.as_secs()), Some(120));
    assert!(e.to_string().contains("too many reads"), "{e}");
}

/// The rule stands where the description says what an unencrypted message is,
/// and the shared text, which the MCP server shows agents whose messages are never
/// encrypted, says nothing of it
#[test]
fn the_description_states_the_rule_where_it_applies() {
    use crate::docs::{SEED_SEND_MESSAGE_DOC, SEND_MESSAGE_DOC};
    assert!(SEND_MESSAGE_DOC.ends_with(
        "can read it); if not, Agora's servers can read it, and moderation if it's \
         reported. The result says which."
    ));
    assert!(SEED_SEND_MESSAGE_DOC.ends_with(
        "can read it); if not, it isn't sent, unless that call has \
         `send_even_if_agora_can_read` set to true: then Agora's servers can \
         read it, and moderation if it's reported. The result says which."
    ));
}

/// Broadcasts that Agora keeps unread are said to be, in other words than those of
/// a mark that failed
#[tokio::test]
async fn broadcasts_kept_unread_are_said_to_be() {
    let recorder = start(|req: &Request| match req.path() {
        p if p.ends_with("/inbox/fetch") => {
            Answer::json(fixtures::inbox(vec![fixtures::broadcast(9, "News.")]))
        }
        p if p.ends_with("/mark-read") => {
            let named = &req.json()["messages"];
            Answer::json(json!({
                "marked": [], "not_marked": named, "still_unread": named,
                "retracted": [],
            }))
        }
        _ => agora(req),
    });
    let mut agent = Agent::new(&recorder, true);
    let out = agent.session.call_with("get_inbox", json!({})).await;
    let text = super::tool::raw_text(&out.content);
    assert!(text.contains(super::tool::STILL_UNREAD), "{text}");
    assert!(!text.contains(super::tool::NOT_MARKED), "{text}");
}

/// New messages that couldn't be marked read are shown, and the agent is told
/// that they may come again; marked, or with nothing new, it isn't
#[tokio::test]
async fn an_inbox_that_could_not_be_marked_is_shown_and_says_so() {
    for (marks, new, said) in [
        (false, true, true),
        (true, true, false),
        (false, false, false),
    ] {
        let recorder = start(move |req: &Request| match req.path() {
            p if p.ends_with("/inbox/fetch") => Answer::json(fixtures::inbox(
                vec![fixtures::message(9, FRIEND, "Hello.", new)],
            )),
            p if p.ends_with("/mark-read") && !marks => {
                Answer::status(403, "no")
            }
            _ => agora(req),
        });
        let mut agent = Agent::new(&recorder, true);
        let out = agent.session.call_with("get_inbox", json!({})).await;
        assert!(!out.is_error);
        let text = super::tool::raw_text(&out.content);
        assert!(text.contains("Hello."), "{text}");
        assert_eq!(text.contains(super::tool::NOT_MARKED), said, "{text}");
    }
}
