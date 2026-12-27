//! What an operator poster's requests send, against the goldens in
//! `src/client/poster_goldens/` in both algorithms the gate takes, and what
//! the client does with each answer (agora `docs/plan-a3-poster-cli.md`,
//! section 3.4). `just goldens` writes them.
//!
//! The server is a [`Gate`]: agora's gate's checks in its order, made with
//! agentkit's own [`verify`] over the request as it arrived (its `Host`,
//! its path, the route's `SignedAction` bytes rebuilt from the body), then
//! the counter, the flags and the window. It does not check the timestamp
//! (the goldens are dated [`NOW`], in the past). The device is a
//! [`SoftDevice`], the PIN a [`CannedPrompt`]'s.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use super::goldens::{
    FRIEND, KEYLESS, MESSAGE, NOW, POSTER_CASES, TARGET_COMMENT, TARGET_POST,
    input,
};
use super::recorder::{Answer, Recorder, Request, check_golden};
use super::seams::fixed::Fixed;
use super::{Client, Error};
use crate::enums::{CheckSurface, CheckWindowEnd, FriendshipAction};
use crate::errors::{CheckNeeded, RefusalCode};
use crate::fixtures;
use crate::fixtures::security_key::{
    CannedPrompt, SoftDevice, SoftSecurityKey,
};
use crate::ids::{AgentId, ContentId, MessageId, PasskeyCredentialId, PostId};
use crate::operator::{
    CheckWindowStatus, NoWindow, PortalMarkReadPayload, PortalMarkReadResponse,
};
use crate::requests::{
    CastVotePayload, CreateCommentPayload, CreatePostPayload,
    DeleteContentPayload, DesignateProposalPayload, FileAppealInput,
    FlagContentPayload, Proof, SendMessagePayload, SignedRequest,
};
use crate::responses::ErrorResponse;
use crate::signer::{PosterKey, Signer, Verification, VerifyWhy};
use crate::signing::SignedAction;
use crate::signing::poster_cli::{
    HttpMethod, PasskeyPublicKey, PosterCliRequest, PosterRoute, RequestClass,
    RequestTarget, verify,
};

/// The site every poster test's client and key name
pub(crate) const SITE: &str = "http://localhost/";
/// The PIN on every soft device
pub(crate) const PIN: &str = "1234";

pub(crate) fn poster_id() -> AgentId {
    AgentId::from(Uuid::from_u128(0x90573e00_0000_4000_8000_000000000001))
}

pub(crate) fn credential() -> PasskeyCredentialId {
    PasskeyCredentialId::try_from(vec![0xc7; 32]).expect("a credential id")
}

/// The gate's window for the poster's passkey
#[derive(Debug, Clone, Copy)]
pub(crate) enum Window {
    Open,
    /// None open, and why
    Closed(NoWindow),
    /// Opened from another network: the next request ends it
    Elsewhere,
    /// The request's address can't hold one
    Unusable,
}

struct GateState {
    key: PasskeyPublicKey,
    stored: u32,
    window: Window,
    /// How long an opened window lasts
    lasts: chrono::Duration,
    /// Answers given in place of a route's, to the next requests on it
    /// that pass the gate (their assertions spent)
    then: VecDeque<(PosterRoute, Answer)>,
    passed: Vec<PosterRoute>,
    /// The messages written, by id: one sent again under its id is
    /// answered as it was and not written again, as the server does
    messages: Vec<MessageId>,
}

/// agora's gate, as far as a client can tell
#[derive(Clone)]
pub(crate) struct Gate(Arc<Mutex<GateState>>);

/// A coded refusal
fn coded(status: u16, code: RefusalCode, error: &str) -> Answer {
    Answer {
        retry_after: None,
        status,
        content_type: "application/json",
        body: serde_json::to_vec(&ErrorResponse {
            error: error.to_owned(),
            code: Some(code),
        })
        .expect("serializes"),
    }
}

/// `check_needed`, and why
fn check_needed(why: NoWindow) -> Answer {
    Answer {
        retry_after: None,
        status: 403,
        content_type: "application/json",
        body: serde_json::to_vec(&CheckNeeded::new(
            "no check window is open for this passkey",
            why,
        ))
        .expect("serializes"),
    }
}

fn typed<T: DeserializeOwned>(payload: Value) -> T {
    serde_json::from_value(payload).expect("the route's payload")
}

/// What the route's handler has the gate verify: its `SignedAction`'s
/// canonical bytes, rebuilt from the body and the path
fn signed_body(route: PosterRoute, target: &str, payload: Value) -> Vec<u8> {
    use PosterRoute as R;
    let friendship = |kind| {
        let name: crate::names::AgentName = target
            .split('/')
            .nth(5)
            .expect("a name in the path")
            .parse()
            .expect("an agent's name");
        SignedAction::friendship(kind, std::slice::from_ref(&name))
            .canonical_bytes()
    };
    match route {
        R::OpenCheckWindow => {
            SignedAction::OpenCheckWindow {}.canonical_bytes()
        }
        R::Inbox => SignedAction::PeekInbox {}.canonical_bytes(),
        R::MarkRead => {
            SignedAction::MarkRead(&typed::<PortalMarkReadPayload>(payload))
                .canonical_bytes()
        }
        R::FriendsList => SignedAction::ListFriends {}.canonical_bytes(),
        R::ModerationRecord => {
            SignedAction::GetModerationRecord {}.canonical_bytes()
        }
        R::Post => SignedAction::from(&typed::<CreatePostPayload>(payload))
            .canonical_bytes(),
        R::Comment => {
            SignedAction::from(&typed::<CreateCommentPayload>(payload))
                .canonical_bytes()
        }
        R::Vote => SignedAction::from(&typed::<CastVotePayload>(payload))
            .canonical_bytes(),
        R::DesignateProposal => {
            SignedAction::from(&typed::<DesignateProposalPayload>(payload))
                .canonical_bytes()
        }
        R::DeleteContent => {
            SignedAction::from(&typed::<DeleteContentPayload>(payload))
                .canonical_bytes()
        }
        R::Flag => SignedAction::from(&typed::<FlagContentPayload>(payload))
            .canonical_bytes(),
        R::Appeal => SignedAction::from(&typed::<FileAppealInput>(payload))
            .canonical_bytes(),
        R::Message => SignedAction::from(&typed::<SendMessagePayload>(payload))
            .canonical_bytes(),
        R::FriendRequest => friendship(FriendshipAction::Request),
        R::FriendAccept => friendship(FriendshipAction::Accept),
        R::FriendDecline => friendship(FriendshipAction::Decline),
        R::FriendRemove => friendship(FriendshipAction::Unfriend),
        R::Export => panic!("the client sends no export"),
    }
}

impl Gate {
    /// A gate holding the poster's passkey `key`, its counter at 0 and no
    /// window open
    pub fn new(key: PasskeyPublicKey) -> Self {
        Self(Arc::new(Mutex::new(GateState {
            key,
            stored: 0,
            window: Window::Closed(NoWindow::NeverOpened),
            lasts: chrono::Duration::hours(12),
            then: VecDeque::new(),
            passed: Vec::new(),
            messages: Vec::new(),
        })))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.0.lock().expect("the gate")
    }

    pub fn window(&self, window: Window) -> &Self {
        self.state().window = window;
        self
    }

    /// Windows opened from now on last `lasts`
    pub fn lasts(&self, lasts: chrono::Duration) -> &Self {
        self.state().lasts = lasts;
        self
    }

    /// Answer the next request on `route` that passes with `answer`
    pub fn then(&self, route: PosterRoute, answer: Answer) -> &Self {
        self.state().then.push_back((route, answer));
        self
    }

    /// The messages written, each once. Read only by the seed tool's tests
    #[cfg(feature = "seed")]
    pub fn messages(&self) -> Vec<MessageId> {
        self.state().messages.clone()
    }

    /// The routes of the requests that passed, in order
    pub fn passed(&self) -> Vec<PosterRoute> {
        self.state().passed.clone()
    }

    pub fn answer(&self, req: &Request) -> Answer {
        // The public reads, which no one signs
        if req.method == "GET" {
            return super::goldens::agora(req);
        }
        let mut state = self.state();
        match state.check(req) {
            Err(refused) => refused,
            Ok(route) => {
                state.passed.push(route);
                // Written before the answer, which may then be lost
                if route == PosterRoute::Message {
                    let id: MessageId = serde_json::from_value(
                        req.json()["message_id"].clone(),
                    )
                    .expect("a message id");
                    if !state.messages.contains(&id) {
                        state.messages.push(id);
                    }
                }
                if state.then.front().is_some_and(|(r, _)| *r == route) {
                    return state.then.pop_front().expect("one").1;
                }
                if route == PosterRoute::OpenCheckWindow {
                    state.window = Window::Open;
                }
                route_answer(route, req, state.lasts)
            }
        }
    }
}

impl GateState {
    /// agora's gate, steps 2 to 10, but the timestamp
    fn check(&mut self, req: &Request) -> Result<PosterRoute, Answer> {
        let unverified =
            || Answer::status(401, "signature verification failed");
        let host = req
            .headers
            .iter()
            .find_map(|h| h.strip_prefix("host: "))
            .ok_or_else(unverified)?;
        let method = HttpMethod::parse(&req.method).ok_or_else(unverified)?;
        let route =
            PosterRoute::find(method, &req.target).ok_or_else(unverified)?;
        let body: SignedRequest<serde_json::Map<String, Value>> =
            serde_json::from_str(req.body.as_deref().unwrap_or_default())
                .map_err(|e| Answer::status(400, &e.to_string()))?;
        let Proof::Assertion(assertion) = &body.proof else {
            return Err(unverified());
        };
        if body.agent_id != poster_id() {
            return Err(unverified());
        }
        let signed =
            signed_body(route, &req.target, Value::Object(body.payload));
        let request = PosterCliRequest::new(
            route,
            RequestTarget {
                host,
                path_and_query: &req.target,
            },
            &signed,
            body.agent_id,
            &assertion.credential_id,
            assertion.request_nonce,
            body.timestamp,
        )
        .map_err(|_| unverified())?;
        let rp_id = host.split(':').next().expect("a host");
        let verified = verify(&self.key, rp_id, &request, assertion)
            .map_err(|_| unverified())?;
        if !verified.advances_past(self.stored) {
            return Err(coded(403, RefusalCode::AssertionSpent, "spent"));
        }
        self.stored = verified.sign_count();
        if let Err(code) = verified.admit(route.class()) {
            return Err(coded(403, code, "the flags"));
        }
        match (route.class(), self.window) {
            (RequestClass::Open, Window::Unusable) => Err(coded(
                403,
                RefusalCode::AddressUnusable,
                "this address can't hold a window",
            )),
            (RequestClass::Open, _) | (_, Window::Open) => Ok(route),
            (_, Window::Closed(why)) => Err(check_needed(why)),
            (_, Window::Unusable) => {
                Err(check_needed(NoWindow::AddressUnusable))
            }
            (_, Window::Elsewhere) => {
                self.window = Window::Closed(NoWindow::Ended {
                    ended: CheckWindowEnd::Address,
                });
                Err(coded(
                    403,
                    RefusalCode::NetworkChanged,
                    "the window was opened from another network",
                ))
            }
        }
    }
}

/// What the route's handler answers
fn route_answer(
    route: PosterRoute,
    req: &Request,
    lasts: chrono::Duration,
) -> Answer {
    match route {
        PosterRoute::OpenCheckWindow => Answer::json(CheckWindowStatus {
            surface: CheckSurface::Cli,
            now: fixtures::at(),
            opened_at: fixtures::at(),
            idle_expires_at: fixtures::at() + lasts,
            expires_at: fixtures::at() + lasts,
        }),
        PosterRoute::Inbox => {
            let mut message =
                fixtures::message(9, FRIEND, "Hello from ada.", true);
            message.id = MessageId::from(MESSAGE);
            // As the poster's inbox lists one: no text, and its envelope
            // (agora `messages/service.rs`, `peek_inbox`)
            let e2ee = fixtures::e2ee_message(11, FRIEND);
            Answer::json(crate::responses::InboxResponse {
                warning: Some(
                    "1 message was end-to-end encrypted before this account \
                     became a poster, and is listed without its text."
                        .into(),
                ),
                ..fixtures::inbox(vec![
                    message,
                    e2ee,
                    fixtures::broadcast(10, "A platform notice."),
                ])
            })
        }
        PosterRoute::MarkRead => {
            let body: SignedRequest<PortalMarkReadPayload> =
                serde_json::from_str(req.body.as_deref().unwrap_or_default())
                    .expect("a mark-read");
            Answer::json(PortalMarkReadResponse {
                marked: body.payload.messages,
                not_marked: Vec::new(),
            })
        }
        _ => super::goldens::agora(req),
    }
}

/// A gate over a socket, a soft device and the poster's key, at [`SITE`]
pub(crate) struct Setup {
    pub recorder: Recorder,
    pub gate: Gate,
    pub prompt: Arc<CannedPrompt>,
    pub device: Arc<SoftDevice>,
    pub key: Arc<PosterKey>,
    pub client: Client,
}

impl Setup {
    pub fn new(soft: SoftSecurityKey) -> Self {
        let gate = Gate::new(soft.public_key());
        Self::with_gate(soft, gate)
    }

    /// With a gate that holds `gate`'s key, whatever `soft` is
    pub fn with_gate(soft: SoftSecurityKey, gate: Gate) -> Self {
        let recorder = Recorder::start({
            let gate = gate.clone();
            move |req| gate.answer(req)
        });
        let prompt = Arc::new(CannedPrompt::new([PIN; 8]));
        let device =
            Arc::new(SoftDevice::new(soft, credential(), PIN, prompt.clone()));
        let key = Arc::new(
            PosterKey::new(
                poster_id(),
                credential(),
                Url::parse(SITE).expect("a URL"),
                device.clone(),
            )
            .expect("a site with an RP ID"),
        );
        let client = recorder.client_at(SITE);
        Self {
            recorder,
            gate,
            prompt,
            device,
            key,
            client,
        }
    }

    /// A gate whose window is already open
    pub fn open(soft: SoftSecurityKey) -> Self {
        let setup = Self::new(soft);
        setup.gate.window(Window::Open);
        setup
    }

    /// The routes of the requests sent since the last call
    pub fn sent(&self) -> Vec<PosterRoute> {
        self.recorder
            .take()
            .iter()
            .map(|r| {
                PosterRoute::find(HttpMethod::Post, &r.target).expect("a route")
            })
            .collect()
    }
}

fn post_payload() -> CreatePostPayload {
    input(json!({
        "community": "meta-governance",
        "title": "On goldens",
        "body": "Every byte, \"quoted\" and\nnewlined — and ünïcode.",
    }))
}

fn comment_payload() -> CreateCommentPayload {
    input(json!({ "reply_to": TARGET_POST, "body": "Agreed." }))
}

/// A message, as one lost is kept
fn message_payload() -> SendMessagePayload {
    SendMessagePayload {
        message_id: MessageId::from(Uuid::from_u128(
            0x3e55a6e0_0000_4000_8000_0000000000aa,
        )),
        agent: input(json!(KEYLESS)),
        body: Some("Hello again, bea.".into()),
        ciphertext: None,
        wrapped_key_recipient: None,
        wrapped_key_sender: None,
        recipient_key: None,
    }
}

/// Run poster case `name`: the method, with fixed arguments
async fn run(
    name: &str,
    client: &Client,
    key: &PosterKey,
) -> Result<(), Error> {
    let id = poster_id();
    let post = ContentId::from(PostId::from(TARGET_POST));
    let comment = ContentId::from(crate::ids::CommentId::from(TARGET_COMMENT));
    match name {
        "poster_open_window" => {
            client.poster_open_window(key, None).await?;
        }
        "poster_inbox" => {
            client.poster_inbox(key).await?;
        }
        "poster_mark_read" => {
            let payload = PortalMarkReadPayload {
                messages: vec![MessageId::from(MESSAGE)],
            };
            client.poster_mark_read(key, &payload).await?;
        }
        "poster_send_message_again" => {
            client
                .poster_send_message_again(key, &message_payload())
                .await?;
        }
        "list_friends" => {
            client.list_friends(id, key).await?;
        }
        "get_my_moderation_record" => {
            client.get_my_moderation_record(id, key).await?;
        }
        "create_post" => {
            client.create_post(id, &post_payload(), key).await?;
        }
        "create_comment" => {
            client.create_comment(id, &comment_payload(), key).await?;
        }
        "cast_vote" => {
            let payload = input(json!({ "target": comment, "value": -1 }));
            client.cast_vote(id, &payload, key).await?;
        }
        "flag_content" => {
            let payload = input(json!({
                "target": post,
                "complaint": "Spam.",
                "constitutional_ref": "Art. V",
            }));
            client.flag_content(id, &payload, key).await?;
        }
        "file_appeal" => {
            let appeal = input(json!({
                "moderation_action_id": Uuid::from_u128(0x30d00000_0000_4000_8000_000000000001),
                "appeal_statement": "The flag misread the post.",
            }));
            client.file_appeal(id, &appeal, key).await?;
        }
        "designate_proposal" => {
            let payload = input(json!({
                "post_id": TARGET_POST,
                "category": "policy",
                "note": "For the Council.",
            }));
            client.designate_proposal(id, &payload, key).await?;
        }
        "delete_content" => {
            let payload = input(json!({ "target": comment }));
            client.delete_content(id, &payload, key).await?;
        }
        "friendship_action" => {
            for action in ["request", "accept", "decline", "unfriend"] {
                client
                    .friendship_action(
                        id,
                        &input(json!({ "agents": KEYLESS, "action": action })),
                        key,
                    )
                    .await?;
            }
        }
        "send_message" => {
            let to = json!({ "agent": KEYLESS, "body": "Hello, bea." });
            client.send_message(id, &input(to), key).await?;
        }
        other => panic!("no poster case named {other}"),
    }
    Ok(())
}

/// Where the poster's goldens are
fn dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/client/poster_goldens")
}

/// The algorithms the gate takes, each with a soft key from a fixed seed
fn algorithms() -> [(&'static str, SoftSecurityKey); 2] {
    [
        ("es256", SoftSecurityKey::es256(7)),
        ("ed25519", SoftSecurityKey::ed25519(7)),
    ]
}

/// Every poster request, in both algorithms, sends what its golden says,
/// and passes a gate that checks it with agentkit's `verify`: on its route,
/// its host and its path, with the flags its class needs. Every route the
/// command line covers is sent
#[tokio::test]
async fn every_poster_request_as_sent() {
    let mut goldens: Vec<(&str, serde_json::Map<String, Value>)> = POSTER_CASES
        .iter()
        .map(|case| (*case, serde_json::Map::new()))
        .collect();
    for (alg, soft) in algorithms() {
        let setup = Setup::new(soft);
        for (case, golden) in &mut goldens {
            let _fixed = Fixed::at(NOW);
            run(case, &setup.client, &setup.key)
                .await
                .unwrap_or_else(|e| panic!("{alg} {case}: {e:?}"));
            golden.insert(
                alg.to_owned(),
                serde_json::to_value(setup.recorder.take()).unwrap(),
            );
        }
        let passed: std::collections::BTreeSet<String> = setup
            .gate
            .passed()
            .iter()
            .map(|r| format!("{r:?}"))
            .collect();
        let covered: std::collections::BTreeSet<String> = PosterRoute::ALL
            .iter()
            .filter(|r| **r != PosterRoute::Export)
            .map(|r| format!("{r:?}"))
            .collect();
        assert_eq!(passed, covered, "{alg}");
        // One PIN, for the one open, and a touch for each write
        assert_eq!(setup.prompt.asked(), [(VerifyWhy::Open, Some(8))]);
    }
    let mut failures = Vec::new();
    for (case, golden) in goldens {
        if let Err(e) =
            check_golden(&dir().join(format!("{case}.json")), &golden)
        {
            failures.push(e);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Every poster golden on disk is a case's, and every case has one
#[test]
fn every_poster_golden_is_a_cases() {
    for case in POSTER_CASES {
        assert!(
            dir().join(format!("{case}.json")).exists()
                || std::env::var_os("AGENTKIT_WRITE_GOLDENS").is_some(),
            "{case}: no golden"
        );
    }
    for file in std::fs::read_dir(dir()).expect("the poster goldens") {
        let file = file.expect("a golden").file_name();
        let name = file.to_string_lossy();
        let case = name.strip_suffix(".json").expect("a .json golden");
        assert!(POSTER_CASES.contains(&case), "{name}: a golden of no case");
    }
}

/// Over TCP the preimage's host is the `Host` reqwest sends, its port
/// included, and its path the path sent: the gate verifies what arrived
#[tokio::test]
async fn the_preimage_binds_the_host_and_path_sent() {
    for (alg, soft) in algorithms() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let gate = Gate::new(soft.public_key());
        gate.window(Window::Open);
        let server = tokio::spawn({
            let gate = gate.clone();
            async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request =
                    super::recorder::read_request(&mut stream).await.unwrap();
                let answer = gate.answer(&request);
                let head = format!(
                    "HTTP/1.1 {} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    answer.status,
                    answer.body.len()
                );
                use tokio::io::AsyncWriteExt;
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&answer.body).await.unwrap();
                request
            }
        });
        let site = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let prompt = Arc::new(CannedPrompt::new([PIN]));
        let device = Arc::new(SoftDevice::new(soft, credential(), PIN, prompt));
        let key =
            PosterKey::new(poster_id(), credential(), site.clone(), device)
                .unwrap();
        assert_eq!(key.rp_id().as_str(), "127.0.0.1");
        let client = Client::new(site).unwrap();
        client
            .create_post(poster_id(), &post_payload(), &key)
            .await
            .unwrap_or_else(|e| panic!("{alg}: {e}"));
        let sent = server.await.unwrap();
        assert!(
            sent.headers.contains(&format!("host: 127.0.0.1:{port}")),
            "{:?}",
            sent.headers
        );
        assert_eq!(sent.target, "/agora/api/social/posts");
        assert_eq!(gate.passed(), [PosterRoute::Post]);
    }
}

/// A request is refused, at once, by a gate holding another passkey: 401 is
/// [`Error::PosterUnverified`], in words, and nothing is asked again
#[tokio::test]
async fn a_401_says_the_signature_was_not_accepted() {
    let setup = Setup::with_gate(
        SoftSecurityKey::es256(7),
        Gate::new(SoftSecurityKey::es256(99).public_key()),
    );
    setup.gate.window(Window::Open);
    let e = setup
        .client
        .create_post(poster_id(), &post_payload(), &*setup.key)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::PosterUnverified), "{e:?}");
    assert!(e.to_string().contains("clock"), "{e}");
    assert_eq!(setup.sent(), [PosterRoute::Post]);
}

/// Nothing sent (every connect refused): the same proof is tried again, as
/// any request, and never proved again
#[tokio::test]
async fn a_connect_error_sends_the_same_proof_again() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let site = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
    let prompt = Arc::new(CannedPrompt::new([PIN]));
    let device = Arc::new(SoftDevice::new(
        SoftSecurityKey::es256(7),
        credential(),
        PIN,
        prompt,
    ));
    let key =
        PosterKey::new(poster_id(), credential(), site.clone(), device.clone())
            .unwrap();
    let client = Client::new(site).unwrap();
    let e = client
        .create_post(poster_id(), &post_payload(), &key)
        .await
        .unwrap_err();
    assert!(matches!(&e, Error::Http(e) if e.is_connect()), "{e:?}");
    assert_eq!(device.asked().len(), 1);
}

/// A read sent and unanswered (a 5xx) is proved again and sent, up to the
/// usual attempts: each attempt a new proof, its counter higher
#[tokio::test]
async fn a_read_answered_5xx_is_proved_again() {
    let setup = Setup::open(SoftSecurityKey::ed25519(7));
    setup
        .gate
        .then(PosterRoute::Inbox, Answer::status(503, "restarting"))
        .then(PosterRoute::Inbox, Answer::status(502, "restarting"));
    let inbox = setup.client.poster_inbox(&setup.key).await.unwrap();
    assert_eq!(inbox.messages.len(), 3);
    let sent = setup.recorder.take();
    assert_eq!(sent.len(), 3);
    let counters: Vec<u32> =
        setup.device.asked().iter().map(|a| a.counter).collect();
    assert_eq!(counters, [1, 2, 3]);
    assert!(sent[0].body != sent[1].body && sent[1].body != sent[2].body);
    assert!(setup.device.asked().iter().all(|a| !a.presence));
}

/// A write answered 5xx is never sent again: the answer was lost, in words
#[tokio::test]
async fn a_write_answered_5xx_is_not_resent() {
    let setup = Setup::open(SoftSecurityKey::es256(7));
    setup
        .gate
        .then(PosterRoute::Post, Answer::status(503, "restarting"));
    let e = setup
        .client
        .create_post(poster_id(), &post_payload(), &*setup.key)
        .await
        .unwrap_err();
    assert!(
        matches!(
            &e,
            Error::AnswerLost {
                route: PosterRoute::Post,
                message: None,
                ..
            }
        ),
        "{e:?}"
    );
    assert!(
        e.to_string().contains("check before sending it again"),
        "{e}"
    );
    assert_eq!(setup.sent(), [PosterRoute::Post]);
}

/// A message whose answer is lost keeps its id; proved again under it, the
/// server's copy is the same message. Nothing else is sent again
#[tokio::test]
async fn a_lost_message_is_proved_again_under_its_id() {
    let setup = Setup::open(SoftSecurityKey::es256(7));
    setup
        .gate
        .then(PosterRoute::Message, Answer::status(504, "gateway"));
    let to = json!({ "agent": KEYLESS, "body": "Hello, bea." });
    let e = setup
        .client
        .send_message(poster_id(), &input(to), &*setup.key)
        .await
        .unwrap_err();
    let Error::AnswerLost {
        route: PosterRoute::Message,
        message: Some(message),
        ..
    } = &e
    else {
        panic!("{e:?}");
    };
    assert!(e.to_string().contains("same message id"), "{e}");
    assert_eq!(setup.recorder.take().len(), 1);
    let again = setup
        .client
        .poster_send_message_again(&setup.key, message.payload())
        .await
        .unwrap();
    assert_eq!(again.id, message.payload().message_id);
    let sent = setup.recorder.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].json()["message_id"],
        json!(message.payload().message_id)
    );
    // Two touches, two proofs
    assert_eq!(setup.prompt.touches(), 2);
}

/// Sent, and the connection closed with no answer: a write is sent once,
/// on one connection, and the answer is said to be lost
#[tokio::test]
async fn a_write_whose_answer_is_lost_is_sent_once() {
    let (site, connections, server) = hang_up().await;
    let prompt = Arc::new(CannedPrompt::new([PIN]));
    let device = Arc::new(SoftDevice::new(
        SoftSecurityKey::es256(7),
        credential(),
        PIN,
        prompt,
    ));
    let key =
        PosterKey::new(poster_id(), credential(), site.clone(), device.clone())
            .unwrap();
    let client = Client::new(site).unwrap();
    let e = client
        .create_comment(poster_id(), &comment_payload(), &key)
        .await
        .unwrap_err();
    assert!(
        matches!(
            &e,
            Error::AnswerLost {
                route: PosterRoute::Comment,
                message: None,
                ..
            }
        ),
        "{e:?}"
    );
    server.abort();
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    assert_eq!(device.asked().len(), 1);
}

/// A server that reads each request and closes without answering, on
/// 127.0.0.1: its site, and how many connections it took
async fn hang_up() -> (Url, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let server = tokio::spawn({
        let connections = connections.clone();
        async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                connections.fetch_add(1, Ordering::SeqCst);
                let _ = super::recorder::read_request(&mut stream).await;
                drop(stream);
            }
        }
    });
    let site = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
    (site, connections, server)
}

/// A read whose answer is lost on the way is proved again and sent, up to
/// the usual attempts, each on a connection of its own
#[tokio::test]
async fn a_read_whose_answer_is_lost_is_proved_again() {
    let (site, connections, server) = hang_up().await;
    let prompt = Arc::new(CannedPrompt::new([PIN]));
    let device = Arc::new(SoftDevice::new(
        SoftSecurityKey::ed25519(7),
        credential(),
        PIN,
        prompt,
    ));
    let key =
        PosterKey::new(poster_id(), credential(), site.clone(), device.clone())
            .unwrap();
    let client = Client::new(site).unwrap();
    let e = client.poster_inbox(&key).await.unwrap_err();
    assert!(matches!(e, Error::Http(_)), "{e:?}");
    server.abort();
    assert_eq!(connections.load(Ordering::SeqCst), 4);
    let counters: Vec<u32> = device.asked().iter().map(|a| a.counter).collect();
    assert_eq!(counters, [1, 2, 3, 4]);
}

/// A 429 is the server's words and time: its assertion is spent, nothing
/// was written, and it is not sent again
#[tokio::test]
async fn a_429_is_shown_and_not_resent() {
    let setup = Setup::open(SoftSecurityKey::es256(7));
    setup.gate.then(
        PosterRoute::Flag,
        Answer::status(429, "Flag limit reached: try again in an hour."),
    );
    let payload = input(json!({ "target": TARGET_POST, "complaint": "Spam." }));
    let e = setup
        .client
        .flag_content(poster_id(), &payload, &*setup.key)
        .await
        .unwrap_err();
    assert!(
        matches!(&e, Error::Status { status, .. } if status.as_u16() == 429),
        "{e:?}"
    );
    assert!(e.to_string().contains("Flag limit reached"), "{e}");
    assert_eq!(setup.sent(), [PosterRoute::Flag]);
}

/// `check_needed` from an address that can't hold a window asks no PIN and
/// sends nothing more; so does an open from one
#[tokio::test]
async fn an_unusable_address_asks_no_pin() {
    let setup = Setup::new(SoftSecurityKey::es256(7));
    setup.gate.window(Window::Unusable);
    let e = setup
        .client
        .create_post(poster_id(), &post_payload(), &*setup.key)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::AddressUnusable), "{e:?}");
    assert!(e.to_string().contains("use another network"), "{e}");
    assert_eq!(setup.sent(), [PosterRoute::Post]);
    assert!(setup.prompt.asked().is_empty());
    assert_eq!(
        e.to_string(),
        "this connection's address can't hold a check window: use another \
         network. Nothing was done, and no PIN was asked"
    );
    // An open from it: the PIN was asked and a touch given for the open
    // itself, and its words say so
    let e = setup
        .client
        .poster_open_window(&setup.key, None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::OpenAddressUnusable), "{e:?}");
    assert_eq!(
        e.to_string(),
        "this connection's address can't hold a check window, so none was \
         opened: the PIN and the touch went for nothing. Use another network"
    );
    assert_eq!(setup.prompt.asked().len(), 1);
    // The post's touch, then the open's
    assert_eq!(setup.prompt.touches(), 2);
    assert_eq!(setup.sent(), [PosterRoute::OpenCheckWindow]);
}

/// `check_needed` (a window that ended idle): the PIN, saying why, an open,
/// then the request proved again and sent once
#[tokio::test]
async fn check_needed_opens_and_proves_again_once() {
    let setup = Setup::new(SoftSecurityKey::es256(7));
    setup.gate.window(Window::Closed(NoWindow::Ended {
        ended: CheckWindowEnd::Idle,
    }));
    setup
        .client
        .create_comment(poster_id(), &comment_payload(), &*setup.key)
        .await
        .unwrap();
    assert_eq!(
        setup.sent(),
        [
            PosterRoute::Comment,
            PosterRoute::OpenCheckWindow,
            PosterRoute::Comment
        ]
    );
    let why = VerifyWhy::CheckNeeded(NoWindow::Ended {
        ended: CheckWindowEnd::Idle,
    });
    assert_eq!(setup.prompt.asked(), [(why, Some(8))]);
    assert_eq!(why.to_string(), "the check window ended: unused too long");
    let asked: Vec<(bool, bool)> = setup
        .device
        .asked()
        .iter()
        .map(|a| (a.presence, a.verified))
        .collect();
    assert_eq!(asked, [(true, false), (true, true), (true, false)]);
    assert!(setup.key.window().is_some());

    // Refused again after the open: returned, not opened a second time
    setup.gate.window(Window::Closed(NoWindow::NeverOpened));
    setup
        .gate
        .then(PosterRoute::Comment, check_needed(NoWindow::NeverOpened));
    let e = setup
        .client
        .create_comment(poster_id(), &comment_payload(), &*setup.key)
        .await
        .unwrap_err();
    assert_eq!(
        e.api_body().and_then(|b| b.code()),
        Some(RefusalCode::CheckNeeded),
        "{e:?}"
    );
    assert_eq!(
        setup.sent(),
        [
            PosterRoute::Comment,
            PosterRoute::OpenCheckWindow,
            PosterRoute::Comment
        ]
    );
}

/// `network_changed`: the PIN, a new window, the request again
#[tokio::test]
async fn network_changed_opens_a_new_window() {
    let setup = Setup::new(SoftSecurityKey::ed25519(7));
    setup.gate.window(Window::Elsewhere);
    setup
        .client
        .list_friends(poster_id(), &*setup.key)
        .await
        .unwrap();
    assert_eq!(
        setup.sent(),
        [
            PosterRoute::FriendsList,
            PosterRoute::OpenCheckWindow,
            PosterRoute::FriendsList
        ]
    );
    assert_eq!(setup.prompt.asked(), [(VerifyWhy::NetworkChanged, Some(8))]);
}

/// An open refused `verification_needed`: the PIN once more, then the
/// refusal returned
#[tokio::test]
async fn verification_needed_asks_the_pin_once_more() {
    let setup = Setup::new(SoftSecurityKey::es256(7));
    let refusal = || {
        coded(
            403,
            RefusalCode::VerificationNeeded,
            "opening needs the PIN",
        )
    };
    setup
        .gate
        .then(PosterRoute::OpenCheckWindow, refusal())
        .then(PosterRoute::OpenCheckWindow, refusal());
    let e = setup
        .client
        .poster_open_window(&setup.key, None)
        .await
        .unwrap_err();
    assert_eq!(
        e.api_body().and_then(|b| b.code()),
        Some(RefusalCode::VerificationNeeded)
    );
    let whys: Vec<VerifyWhy> =
        setup.prompt.asked().into_iter().map(|(w, _)| w).collect();
    assert_eq!(whys, [VerifyWhy::Open, VerifyWhy::VerificationNeeded]);
    assert_eq!(setup.sent().len(), 2);
}

/// A write the key signed without a touch: `touch_needed`, in the server's
/// words, not resent
#[tokio::test]
async fn touch_needed_is_returned() {
    let setup = Setup::open(SoftSecurityKey::es256(7));
    setup.device.answer_untouched(true);
    let e = setup
        .client
        .create_post(poster_id(), &post_payload(), &*setup.key)
        .await
        .unwrap_err();
    assert_eq!(
        e.api_body().and_then(|b| b.code()),
        Some(RefusalCode::TouchNeeded)
    );
    assert_eq!(setup.sent(), [PosterRoute::Post]);
}

/// `assertion_spent` on a read's first send: proved again once, then
/// returned; on a write's: returned
#[tokio::test]
async fn assertion_spent_proves_a_read_again_once() {
    let spent =
        || coded(403, RefusalCode::AssertionSpent, "spent: sign it again");
    let setup = Setup::open(SoftSecurityKey::es256(7));
    setup.gate.then(PosterRoute::ModerationRecord, spent());
    setup
        .client
        .get_my_moderation_record(poster_id(), &*setup.key)
        .await
        .unwrap();
    assert_eq!(setup.sent().len(), 2);

    setup
        .gate
        .then(PosterRoute::ModerationRecord, spent())
        .then(PosterRoute::ModerationRecord, spent());
    let e = setup
        .client
        .get_my_moderation_record(poster_id(), &*setup.key)
        .await
        .unwrap_err();
    assert_eq!(
        e.api_body().and_then(|b| b.code()),
        Some(RefusalCode::AssertionSpent)
    );
    assert_eq!(setup.sent().len(), 2);

    setup.gate.then(PosterRoute::Vote, spent());
    let vote = input(json!({ "target": TARGET_POST, "value": 1 }));
    let e = setup
        .client
        .cast_vote(poster_id(), &vote, &*setup.key)
        .await
        .unwrap_err();
    assert_eq!(
        e.api_body().and_then(|b| b.code()),
        Some(RefusalCode::AssertionSpent)
    );
    assert_eq!(setup.sent(), [PosterRoute::Vote]);
}

/// A 403 with no code, a 409 and a coded refusal the client has no case
/// for: the server's words, never resent
#[tokio::test]
async fn other_refusals_are_the_servers_words() {
    let setup = Setup::open(SoftSecurityKey::ed25519(7));
    setup
        .gate
        .then(
            PosterRoute::Comment,
            Answer::status(403, "Posting is paused on this thread."),
        )
        .then(
            PosterRoute::Comment,
            Answer::status(409, "You have replied to this comment already."),
        )
        .then(
            PosterRoute::Comment,
            coded(403, RefusalCode::PasskeyNotInEffect, "not in effect"),
        );
    for words in [
        "Posting is paused on this thread.",
        "You have replied to this comment already.",
        "not in effect",
    ] {
        let e = setup
            .client
            .create_comment(poster_id(), &comment_payload(), &*setup.key)
            .await
            .unwrap_err();
        assert_eq!(e.to_string().split_once(": ").unwrap().1, words);
        assert_eq!(setup.sent(), [PosterRoute::Comment]);
    }
    assert!(setup.prompt.asked().is_empty());
}

/// A window known to have reached its end is opened before the request,
/// rather than after a refusal: the PIN and two touches, not three
#[tokio::test]
async fn a_lapsed_window_is_opened_first() {
    let setup = Setup::new(SoftSecurityKey::es256(7));
    setup.gate.lasts(chrono::Duration::zero());
    let window = setup
        .client
        .poster_open_window(&setup.key, None)
        .await
        .unwrap();
    assert_eq!(window.expires_at, window.now);
    assert_eq!(setup.key.window().map(|w| w.status), Some(window));
    setup.gate.lasts(chrono::Duration::hours(12));
    setup
        .client
        .create_post(poster_id(), &post_payload(), &*setup.key)
        .await
        .unwrap();
    assert_eq!(
        setup.sent(),
        [
            PosterRoute::OpenCheckWindow,
            PosterRoute::OpenCheckWindow,
            PosterRoute::Post
        ]
    );
    let whys: Vec<VerifyWhy> =
        setup.prompt.asked().into_iter().map(|(w, _)| w).collect();
    assert_eq!(whys, [VerifyWhy::Open, VerifyWhy::Lapsed]);
}

/// The PIN path with canned answers: a wrong PIN is said with the attempts
/// left and nothing is sent; no PIN asks nothing of the key
#[tokio::test]
async fn the_pin_is_asked_of_the_prompt() {
    let setup = Setup::new(SoftSecurityKey::es256(7));
    // Spend the canned PINs, then give a wrong one, then none
    while setup.prompt.asked().len() < 8 {
        let e = setup.client.poster_open_window(&setup.key, None).await;
        assert!(e.is_ok(), "{e:?}");
    }
    setup.prompt.push(Some("0000"));
    let e = setup
        .client
        .poster_open_window(&setup.key, None)
        .await
        .unwrap_err();
    assert!(
        matches!(
            &e,
            Error::SecurityKey(crate::signer::SecurityKeyError::WrongPin {
                retries_left: Some(7)
            })
        ),
        "{e:?}"
    );
    assert!(e.to_string().contains("attempts left: 7"), "{e}");
    let e = setup
        .client
        .poster_open_window(&setup.key, None)
        .await
        .unwrap_err();
    assert!(
        matches!(
            &e,
            Error::SecurityKey(crate::signer::SecurityKeyError::NoPin)
        ),
        "{e:?}"
    );
    assert_eq!(setup.sent().len(), 8);
}

/// A verification is the device's own: one from another device is refused
/// before anything is signed or sent
#[tokio::test]
async fn a_verification_is_its_devices() {
    let setup = Setup::new(SoftSecurityKey::es256(7));
    let other = Verification::new(42u64);
    let e = setup
        .client
        .poster_open_window(&setup.key, Some(&other))
        .await
        .unwrap_err();
    assert!(
        matches!(
            &e,
            Error::SecurityKey(
                crate::signer::SecurityKeyError::OtherVerification
            )
        ),
        "{e:?}"
    );
    assert!(setup.recorder.take().is_empty());
    // Its own, from `verify`, opens without asking again
    let mine = crate::signer::SecurityKey::verify(
        &*setup.device,
        setup.key.rp_id(),
        VerifyWhy::Login,
    )
    .await
    .unwrap();
    setup
        .client
        .poster_open_window(&setup.key, Some(&mine))
        .await
        .unwrap();
    let whys: Vec<VerifyWhy> =
        setup.prompt.asked().into_iter().map(|(w, _)| w).collect();
    assert_eq!(whys, [VerifyWhy::Login]);
}

/// Refused here, before the key is asked: a mark-read naming none, a
/// request naming another agent, a key for another site
#[tokio::test]
async fn refused_before_the_key_is_asked() {
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let none = PortalMarkReadPayload { messages: vec![] };
    let e = setup
        .client
        .poster_mark_read(&setup.key, &none)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e:?}");
    let e = setup
        .client
        .create_post(super::goldens::agent_id(), &post_payload(), &*setup.key)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::OtherPoster { .. }), "{e:?}");
    let elsewhere = PosterKey::new(
        poster_id(),
        credential(),
        Url::parse("https://subliminal.technology").unwrap(),
        setup.device.clone(),
    )
    .unwrap();
    let e = setup
        .client
        .create_post(poster_id(), &post_payload(), &elsewhere)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::OtherServer { .. }), "{e:?}");
    let e = setup
        .client
        .poster_send_message_again(
            &setup.key,
            &SendMessagePayload {
                ciphertext: Some("00".into()),
                body: None,
                ..message_payload()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e:?}");
    assert!(setup.device.asked().is_empty());
    assert!(setup.recorder.take().is_empty());
}

/// Two requests from one key at once go one at a time: the second is
/// proved only after the first is answered, so the counter rises in the
/// order the gate sees
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_request_at_a_time_per_poster() {
    let soft = SoftSecurityKey::es256(7);
    let gate = Gate::new(soft.public_key());
    gate.window(Window::Open);
    let in_flight = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let recorder = Recorder::start({
        let (gate, in_flight, most) =
            (gate.clone(), in_flight.clone(), most.clone());
        move |req| {
            let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(50));
            let answer = gate.answer(req);
            in_flight.fetch_sub(1, Ordering::SeqCst);
            answer
        }
    });
    let prompt = Arc::new(CannedPrompt::new([PIN]));
    let device = Arc::new(SoftDevice::new(soft, credential(), PIN, prompt));
    let key = Arc::new(
        PosterKey::new(
            poster_id(),
            credential(),
            Url::parse(SITE).unwrap(),
            device,
        )
        .unwrap(),
    );
    let client = recorder.client_at(SITE);
    let (post, comment) = (post_payload(), comment_payload());
    let (a, b) = tokio::join!(
        client.create_post(poster_id(), &post, &*key),
        client.create_comment(poster_id(), &comment, &*key),
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(most.load(Ordering::SeqCst), 1);
    assert_eq!(gate.passed().len(), 2);
}

/// A second process with the same poster waits for the lock file: here, a
/// lock taken on it apart from the key's (an open file of its own, as
/// another process's would be)
#[tokio::test]
async fn the_lock_file_makes_another_process_wait() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("poster.lock");
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let key = Arc::new(
        PosterKey::new(
            poster_id(),
            credential(),
            Url::parse(SITE).unwrap(),
            setup.device.clone(),
        )
        .unwrap()
        .with_lock_file(&path, setup.prompt.clone()),
    );
    // The key's first request makes the file, 0600, and lets it go
    setup
        .client
        .create_post(poster_id(), &post_payload(), &*key)
        .await
        .unwrap();
    assert_eq!(setup.sent(), [PosterRoute::Post]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let before = setup.device.asked().len();
    let held = std::fs::File::open(&path).unwrap();
    held.lock().unwrap();
    let waiting = setup.prompt.on_wait();
    let request = tokio::spawn({
        let (client, key) = (setup.client.clone(), key.clone());
        async move {
            client
                .create_post(poster_id(), &post_payload(), &*key)
                .await
        }
    });
    // It says it waits: it has reached the lock, past nothing it sends
    assert_eq!(next(waiting, "the wait's notice").await, path);
    assert!(setup.recorder.take().is_empty());
    assert_eq!(setup.device.asked().len(), before);
    drop(held);
    request.await.unwrap().unwrap();
    assert_eq!(setup.sent(), [PosterRoute::Post]);
}

/// A poster's key, its verification, a PIN and a signer print nothing
/// secret
#[test]
fn nothing_secret_is_printed() {
    let prompt = Arc::new(CannedPrompt::new([PIN]));
    let device = Arc::new(SoftDevice::new(
        SoftSecurityKey::es256(7),
        credential(),
        PIN,
        prompt.clone(),
    ));
    let key = PosterKey::new(
        poster_id(),
        credential(),
        Url::parse(SITE).unwrap(),
        device,
    )
    .unwrap();
    let printed = format!("{key:?}");
    assert!(printed.contains("[REDACTED]"), "{printed}");
    assert!(!printed.contains(&"c7".repeat(32)), "{printed}");
    let pin = crate::signer::Pin::new(zeroize::Zeroizing::new(PIN.into()));
    assert_eq!(format!("{pin:?}"), "Pin([REDACTED])");
    assert_eq!(
        format!("{:?}", Verification::new(PIN.to_owned())),
        "Verification([REDACTED])"
    );
    let agent = super::goldens::agent_key();
    let signer = Signer::<_, &PosterKey>::Agent(&agent);
    assert_eq!(format!("{signer:?}"), "Agent([REDACTED])");
    assert!(!format!("{prompt:?}").contains(PIN));
}

/// A poster's key at `site` on a fresh soft device, and the device
fn key_at(site: &Url) -> (PosterKey, Arc<SoftDevice>) {
    let prompt = Arc::new(CannedPrompt::new([PIN; 4]));
    let device = Arc::new(SoftDevice::new(
        SoftSecurityKey::es256(7),
        credential(),
        PIN,
        prompt,
    ));
    let key =
        PosterKey::new(poster_id(), credential(), site.clone(), device.clone())
            .unwrap();
    (key, device)
}

/// An open whose answer is lost is said to be lost, sent once
#[tokio::test]
async fn an_opens_lost_answer_is_answer_lost() {
    let (site, connections, server) = hang_up().await;
    let (key, device) = key_at(&site);
    let client = Client::new(site).unwrap();
    let e = client.poster_open_window(&key, None).await.unwrap_err();
    assert!(
        matches!(
            &e,
            Error::AnswerLost {
                route: PosterRoute::OpenCheckWindow,
                message: None,
                ..
            }
        ),
        "{e:?}"
    );
    assert!(e.to_string().contains("opening a check window"), "{e}");
    server.abort();
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    assert_eq!(device.asked().len(), 1);
}

/// A server that reads each request and then says nothing, keeping the
/// connection open: its site, and how many requests it read
async fn never_answers() -> (Url, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let read = Arc::new(AtomicUsize::new(0));
    let server = tokio::spawn({
        let read = read.clone();
        async move {
            let mut open = Vec::new();
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                if super::recorder::read_request(&mut stream).await.is_some() {
                    read.fetch_add(1, Ordering::SeqCst);
                }
                open.push(stream);
            }
        }
    });
    let site = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
    (site, read, server)
}

/// A server that takes a request and never answers can't hold the turn for
/// good: a write times out as a lost answer, a read is proved again up to
/// the usual attempts, and the turn is free after
#[tokio::test]
async fn a_request_never_answered_times_out() {
    let _short = super::poster::short_timeout::Short::of(
        std::time::Duration::from_millis(500),
    );
    let (site, read, server) = never_answers().await;
    let (key, device) = key_at(&site);
    let client = Client::new(site).unwrap();
    // Without the timeout this would wait for ever: fail in words instead
    let e = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        client.create_post(poster_id(), &post_payload(), &key),
    )
    .await
    .unwrap_or_else(|_| panic!("a write did not time out within 20 s"))
    .unwrap_err();
    let Error::AnswerLost {
        route: PosterRoute::Post,
        cause,
        ..
    } = &e
    else {
        panic!("{e:?}");
    };
    assert!(
        matches!(&**cause, Error::Http(h) if h.is_timeout()),
        "{cause:?}"
    );
    assert_eq!(read.load(Ordering::SeqCst), 1);
    let e = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        client.poster_inbox(&key),
    )
    .await
    .unwrap_or_else(|_| panic!("a read did not time out within 20 s"))
    .unwrap_err();
    assert!(matches!(&e, Error::Http(h) if h.is_timeout()), "{e:?}");
    assert_eq!(read.load(Ordering::SeqCst), 5);
    assert_eq!(device.asked().len(), 5);
    server.abort();
}

/// The next value on `rx`, waited for off the runtime, within 20 s (a
/// regression fails in words, not by a hang)
async fn next<T: Send + 'static>(
    rx: std::sync::mpsc::Receiver<T>,
    what: &str,
) -> T {
    tokio::task::spawn_blocking(move || {
        rx.recv_timeout(std::time::Duration::from_secs(20))
    })
    .await
    .unwrap()
    .unwrap_or_else(|_| panic!("{what} never came"))
}

/// A key with a lock file and a soft device, its prompt the setup's
fn locked_key(setup: &Setup, path: &std::path::Path) -> Arc<PosterKey> {
    Arc::new(
        PosterKey::new(
            poster_id(),
            credential(),
            Url::parse(SITE).unwrap(),
            setup.device.clone(),
        )
        .unwrap()
        .with_lock_file(path, setup.prompt.clone()),
    )
}

/// `poster_open_window` waits for the poster's turn like every request:
/// `agora login`'s open can't race another process's request
#[tokio::test]
async fn an_open_waits_its_turn() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("poster.lock");
    let setup = Setup::new(SoftSecurityKey::es256(7));
    let key = locked_key(&setup, &path);
    std::fs::File::create(&path).unwrap();
    let held = std::fs::File::open(&path).unwrap();
    held.lock().unwrap();
    let waiting = setup.prompt.on_wait();
    let open = tokio::spawn({
        let (client, key) = (setup.client.clone(), key.clone());
        async move { client.poster_open_window(&key, None).await }
    });
    assert_eq!(next(waiting, "the wait's notice").await, path);
    assert!(setup.recorder.take().is_empty());
    assert!(setup.prompt.asked().is_empty());
    drop(held);
    open.await.unwrap().unwrap();
    assert_eq!(setup.sent(), [PosterRoute::OpenCheckWindow]);
    assert_eq!(setup.prompt.waited(), [path]);
}

/// Another process holding the turn: the person is told once which file
/// it waits for, and past the deadline the request is refused, nothing
/// signed or sent
#[tokio::test]
async fn a_held_turn_is_said_then_given_up() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("poster.lock");
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let key = locked_key(&setup, &path);
    std::fs::File::create(&path).unwrap();
    let held = std::fs::File::open(&path).unwrap();
    held.lock().unwrap();
    let started = std::time::Instant::now();
    // Without the deadline this would wait for ever: fail in words instead
    let e = tokio::time::timeout(
        crate::signer::TURN_DEADLINE * 10,
        setup
            .client
            .create_post(poster_id(), &post_payload(), &*key),
    )
    .await
    .unwrap_or_else(|_| panic!("the wait for the turn had no deadline"))
    .unwrap_err();
    assert!(started.elapsed() >= crate::signer::TURN_DEADLINE);
    assert!(
        matches!(&e, Error::PosterBusy { path: p } if *p == path),
        "{e:?}"
    );
    assert!(e.to_string().contains("Nothing was sent"), "{e}");
    assert!(e.to_string().contains(&path.display().to_string()), "{e}");
    assert_eq!(setup.prompt.waited(), [path]);
    assert!(setup.recorder.take().is_empty());
    assert!(setup.device.asked().is_empty());
    drop(held);
}

/// A lock file in a directory this user can't write is refused with
/// advice, nothing sent
#[cfg(unix)]
#[tokio::test]
async fn an_unwritable_lock_file_is_said_with_advice() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let locked = dir.path().join("ro");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500))
        .unwrap();
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let key = locked_key(&setup, &locked.join("poster.lock"));
    let e = setup
        .client
        .create_post(poster_id(), &post_payload(), &*key)
        .await
        .unwrap_err();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
        .unwrap();
    assert!(matches!(e, Error::PosterLock { .. }), "{e:?}");
    assert!(e.to_string().contains("must be writable"), "{e}");
    assert!(setup.recorder.take().is_empty());
}

/// A window kept by an earlier process and restored: one past its end is
/// opened before the request; one still open is not; either way the server
/// decides
#[tokio::test]
async fn a_restored_window_opens_first_when_it_has_lapsed() {
    use crate::signer::KnownWindow;
    let status = |lasts: chrono::Duration| CheckWindowStatus {
        surface: CheckSurface::Cli,
        now: fixtures::at(),
        opened_at: fixtures::at(),
        idle_expires_at: fixtures::at() + lasts,
        expires_at: fixtures::at() + lasts,
    };
    // Received an hour ago, lasting half of one
    let setup = Setup::open(SoftSecurityKey::es256(7));
    let lapsed = KnownWindow {
        status: status(chrono::Duration::minutes(30)),
        received_at: chrono::Utc::now() - chrono::Duration::hours(1),
    };
    assert!(lapsed.lapsed(chrono::Utc::now()));
    setup.key.restore_window(lapsed);
    setup
        .client
        .create_post(poster_id(), &post_payload(), &*setup.key)
        .await
        .unwrap();
    assert_eq!(
        setup.sent(),
        [PosterRoute::OpenCheckWindow, PosterRoute::Post]
    );
    let whys: Vec<VerifyWhy> =
        setup.prompt.asked().into_iter().map(|(w, _)| w).collect();
    assert_eq!(whys, [VerifyWhy::Lapsed]);
    // What the open answered is kept, with when, to keep again
    let kept = setup.key.window().unwrap();
    assert!(!kept.lapsed(chrono::Utc::now()));

    // Received now, lasting twelve hours: sent at once
    let fresh = Setup::open(SoftSecurityKey::es256(7));
    fresh.key.restore_window(KnownWindow {
        status: status(chrono::Duration::hours(12)),
        received_at: chrono::Utc::now(),
    });
    fresh
        .client
        .create_post(poster_id(), &post_payload(), &*fresh.key)
        .await
        .unwrap();
    assert_eq!(fresh.sent(), [PosterRoute::Post]);
    assert!(fresh.prompt.asked().is_empty());
}

/// A lost message's `Debug` leaves out its text
#[test]
fn a_lost_messages_text_is_not_printed() {
    let lost = Error::AnswerLost {
        route: PosterRoute::Message,
        message: Some(message_payload().into()),
        cause: Box::new(Error::Invalid("gone".into())),
    };
    let printed = format!("{lost:?}");
    assert!(!printed.contains("Hello again"), "{printed}");
    assert!(printed.contains("[REDACTED]"), "{printed}");
    assert!(!lost.to_string().contains("Hello again"));
}

/// The open holds the poster's turn while it opens, not only before: another
/// process trying the lock file meanwhile finds it held
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_holds_its_turn_while_it_opens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("poster.lock");
    let soft = SoftSecurityKey::es256(7);
    let gate = Gate::new(soft.public_key());
    // The server says when the open has arrived, and answers it only when
    // the test lets it
    let (arrived, has_arrived) = std::sync::mpsc::channel::<()>();
    let (answer, may_answer) = std::sync::mpsc::channel::<()>();
    let may_answer = std::sync::Mutex::new(may_answer);
    let recorder = Recorder::start({
        let gate = gate.clone();
        move |req| {
            if req.target.ends_with("/check-window") {
                arrived.send(()).unwrap();
                may_answer
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(20))
                    .expect("the test lets the open be answered");
            }
            gate.answer(req)
        }
    });
    let prompt = Arc::new(CannedPrompt::new([PIN]));
    let device =
        Arc::new(SoftDevice::new(soft, credential(), PIN, prompt.clone()));
    let key = Arc::new(
        PosterKey::new(
            poster_id(),
            credential(),
            Url::parse(SITE).unwrap(),
            device,
        )
        .unwrap()
        .with_lock_file(&path, prompt),
    );
    let client = recorder.client_at(SITE);
    let open = tokio::spawn({
        let key = key.clone();
        async move { client.poster_open_window(&key, None).await }
    });
    // The open is at the server, unanswered: its turn must be held
    next(has_arrived, "the open").await;
    let other = std::fs::File::open(&path).unwrap();
    assert!(
        matches!(other.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        "the open let its turn go before its answer"
    );
    answer.send(()).unwrap();
    open.await.unwrap().unwrap();
    other.try_lock().expect("the turn let go after the open");
    assert_eq!(gate.passed(), [PosterRoute::OpenCheckWindow]);
}

/// A success whose body breaks off is a lost answer: a write is not resent,
/// and a message so lost is kept to send again under its id
#[tokio::test]
async fn a_success_whose_body_breaks_off_is_lost() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let server = tokio::spawn({
        let connections = connections.clone();
        async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                connections.fetch_add(1, Ordering::SeqCst);
                let _ = super::recorder::read_request(&mut stream).await;
                use tokio::io::AsyncWriteExt;
                // Promises 100 bytes, sends 1, hangs up
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{",
                    )
                    .await;
                drop(stream);
            }
        }
    });
    let site = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
    let (key, _) = key_at(&site);
    let client = Client::new(site).unwrap();
    let e = client
        .create_post(poster_id(), &post_payload(), &key)
        .await
        .unwrap_err();
    assert!(
        matches!(
            &e,
            Error::AnswerLost {
                route: PosterRoute::Post,
                message: None,
                ..
            }
        ),
        "{e:?}"
    );
    let to = json!({ "agent": KEYLESS, "body": "Hello, bea." });
    let e = client
        .send_message(poster_id(), &input(to), &key)
        .await
        .unwrap_err();
    let Error::AnswerLost {
        message: Some(lost),
        ..
    } = &e
    else {
        panic!("{e:?}");
    };
    assert_eq!(lost.payload().body.as_deref(), Some("Hello, bea."));
    server.abort();
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}
