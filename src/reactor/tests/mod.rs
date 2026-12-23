//! Shared harness for the reactor tests: a mock transport ([`MockInference`] and
//! friends), an in-memory [`Storage`], the [`TestAgent`], and the fixtures that
//! build them. The tests themselves live in per-concern submodules that pull
//! this in with `use super::*`:
//!
//! - [`scheduling`] — round-major lockstep, the stall cap, `PauseTurn`
//!   continuation, the turn-order invariant, and mixed-cohort routing.
//! - [`cache_stability`] — whole sessions replayed through two cache models.
//! - [`errors`] — one agent's failure doesn't abort the cohort, and per-item
//!   retry classification.
//! - [`mixed_models`] — one reactor, an endpoint offering several models:
//!   per-agent routing by requested id, and rejection of an unoffered id.
//! - [`notifications`] — the drain half of the defaults: pushes seat at turn
//!   boundaries and a quiescent turn with pending pushes continues.
//! - [`persistence`] — one bulk save/load, and partial-save recovery.
//! - [`tools`] — the tool-dispatch half of the default `handle`.
//! - [`truncation`] — the `MaxTokens` path of the default `handle`: budget
//!   bump, ceiling clamp, and stall.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use misanthropic::model::ModelInfo;
use misanthropic::prompt::Prompt;
use misanthropic::prompt::message::Role;
use misanthropic::response::{self, StopReason};
use misanthropic::tool::Tool;
use serde::Serialize;

use super::backend::{Inference, Loaded, NoVersion, SaveError, Saved, Storage};
use super::inference::Quirks;
use super::{Agent, AgentNotFound, Control, Outcome, RetryAfter, State};
use crate::ids::AgentId;

// Reactor types the test submodules reach through `use super::*` but the harness
// itself doesn't touch — re-exported so the submodules stay a bare glob import.
pub(crate) use super::{
    ErrorKind, ErrorReport, LoadedAgents, MAX_INFER_RETRIES, Reactor, Report,
    Run, Stop, StopLevel, load_agents,
};

// Its echo tool is a `#[tool]`-macro tool, gated as in [`tools`].
#[cfg(feature = "schemars")]
mod cache_stability;
mod errors;
mod mixed_models;
mod notifications;
mod persistence;
mod scheduling;
mod stopping;
// The tool tests build a `#[tool]`-macro tool, which needs its argument struct's
// `schemars::JsonSchema` — gated on that feature (`--all-features` covers it).
#[cfg(feature = "schemars")]
mod tools;
mod truncation;

// ---------------------------------------------------------------------------
// Shared error: serves as Agent::Error, Storage::Error, and Inference::Error.
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub(crate) enum TestError {
    #[error("tool: {0}")]
    Tool(#[from] Box<dyn std::error::Error + Send + Sync>),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(#[from] AgentNotFound),
    #[error("{0}")]
    Msg(String),
    /// A transient error carrying a retry hint, for exercising classification.
    #[error("transient, retry after {0:?}")]
    Transient(Duration),
    /// The endpoint could not be reached (a refused connection, say).
    #[error("unreachable")]
    Unreachable,
}

impl RetryAfter for TestError {
    fn retry_after(&self) -> Option<Duration> {
        match self {
            TestError::Transient(d) => Some(*d),
            TestError::Unreachable => Some(Duration::from_millis(1)),
            _ => None,
        }
    }

    fn unreachable(&self) -> bool {
        matches!(self, TestError::Unreachable)
    }
}

// ---------------------------------------------------------------------------
// Agent — uses the DEFAULT `handle`; only `on_quiesce` is overridden (the test
// agents register no tools, so every response is quiescent).
// ---------------------------------------------------------------------------

#[derive(
    Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize,
)]
enum Behavior {
    /// Finish cleanly after `turns_left` quiescent responses.
    Complete,
    /// `on_quiesce` returns `Err` (a drive error) on the first response.
    ErrHandle,
    /// `on_quiesce` always stalls — the reactor should cap and fail it.
    Stall,
    /// Like `Complete`, but panics where it would finish, taking the whole
    /// run down with it.
    Panic,
    /// `on_init` fails: the session never starts, and nothing is saved.
    ErrInit,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct TestState {
    behavior: Behavior,
    turns_left: usize,
    /// `Some` makes `Serialize` fail — for proving serialize failures are
    /// never silent.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "poisoned"
    )]
    poison: Option<()>,
}

/// Only reached when the field is `Some` (`skip_serializing_if` skips `None`).
fn poisoned<S: serde::Serializer>(
    _: &Option<()>,
    _: S,
) -> Result<S::Ok, S::Error> {
    Err(serde::ser::Error::custom("poisoned state"))
}

impl State for TestState {}

struct TestAgent {
    id: AgentId,
    state: TestState,
    prompt: Prompt,
    tools: misanthropic::tool::ToolBox,
    model: ModelInfo,
    /// Times `on_teardown` ran. The contract is exactly once, however the
    /// drive ends.
    teardowns: Arc<AtomicUsize>,
    /// Times `on_saved` ran: once for a complete session whose save
    /// committed, else never.
    saves: Arc<AtomicUsize>,
    /// The [`Agent::Context`] received at construction, for asserting the
    /// plumbing.
    ctx: &'static str,
    /// What [`Agent::on_admit`] received, for asserting the handshake.
    admitted: Arc<Mutex<Option<Quirks>>>,
    /// Times [`Agent::on_stop`] ran: at most once a session.
    stops: Arc<AtomicUsize>,
    /// `on_stop` closes with one more turn, then completes, as the seed
    /// agent's memory turn does. Otherwise it does as the default does.
    closes: bool,
    /// Raised to `EndTurn` in `on_init`: the signal arriving while the
    /// session is being set up.
    stop_on_init: Option<Stop>,
    /// Its requests may be abandoned on a stop (`abandonable_on_stop`)
    abandonable: bool,
    /// Times `abandon_on_stop` ran
    abandons: Arc<AtomicUsize>,
    /// Each `on_settled`'s `saved`
    settled: Arc<Mutex<Vec<bool>>>,
}

impl TestAgent {
    fn push_user(&mut self, text: &str) -> Result<(), TestError> {
        self.prompt
            .push_message((Role::User, text.to_string()))
            .map_err(|e| TestError::Msg(e.to_string()))?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl Agent for TestAgent {
    type State = TestState;
    type Context = &'static str;
    type Error = TestError;

    fn new(
        id: AgentId,
        state: TestState,
        context: &'static str,
    ) -> Result<Self, TestError> {
        let mut agent = Self {
            id,
            state,
            prompt: Prompt::default(),
            tools: misanthropic::tool::ToolBox::new(),
            model: model_info(false),
            teardowns: Arc::new(AtomicUsize::new(0)),
            saves: Arc::new(AtomicUsize::new(0)),
            ctx: context,
            admitted: Arc::new(Mutex::new(None)),
            stops: Arc::new(AtomicUsize::new(0)),
            closes: false,
            stop_on_init: None,
            abandonable: false,
            abandons: Arc::default(),
            settled: Arc::default(),
        };
        // Establish the "ends in a user turn" invariant.
        agent.push_user("start")?;
        Ok(agent)
    }

    fn id(&self) -> AgentId {
        self.id
    }

    fn state(&self) -> &TestState {
        &self.state
    }

    fn prompt(&self) -> &Prompt {
        &self.prompt
    }

    fn parts(&mut self) -> (&mut misanthropic::tool::ToolBox, &mut Prompt) {
        (&mut self.tools, &mut self.prompt)
    }

    fn model(&self) -> ModelInfo {
        self.model.clone()
    }

    /// The default keeps nothing; the tests want proof of the handshake.
    fn on_admit(&mut self, _model: &ModelInfo, quirks: &Quirks) {
        *self.admitted.lock().unwrap() = Some(*quirks);
    }

    /// The default, plus the counter — so a test can prove teardown ran.
    async fn on_teardown(&mut self) -> Result<(), TestError> {
        self.teardowns.fetch_add(1, Ordering::SeqCst);
        let (tools, prompt) = self.parts();
        tools.on_teardown(prompt).await?;
        Ok(())
    }

    async fn on_saved(&mut self) -> Result<(), TestError> {
        // A runner's record of sessions in flight ends at the save, before
        // the session's clean-up (0.193.1); a save retried at the run's end
        // follows a settle that didn't save
        assert!(
            !self.settled.lock().unwrap().is_empty(),
            "on_settled runs before on_saved"
        );
        self.saves.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn on_settled(&mut self, saved: bool) -> Result<(), TestError> {
        self.settled.lock().unwrap().push(saved);
        Ok(())
    }

    fn abandonable_on_stop(&self) -> bool {
        self.abandonable
    }

    async fn abandon_on_stop(&mut self) -> Result<Control, TestError> {
        self.abandons.fetch_add(1, Ordering::SeqCst);
        Ok(Control::Done(Outcome::Complete))
    }

    async fn on_init(&mut self) -> Result<(), TestError> {
        if self.state.behavior == Behavior::ErrInit {
            // A start that refused its state, having changed it
            self.state.turns_left = 999;
            return Err(TestError::Msg("refused".into()));
        }
        if let Some(stop) = &self.stop_on_init {
            stop.request(StopLevel::EndTurn);
        }
        let (tools, prompt) = self.parts();
        tools.prepare(prompt).await?;
        Ok(())
    }

    async fn on_stop(&mut self) -> Result<Control, TestError> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        if !self.closes {
            // The trait default
            return Ok(Control::Done(Outcome::Failed));
        }
        // The prompt already ends in the user turn `on_quiesce` seated.
        self.state.turns_left = 1;
        Ok(Control::Continue)
    }

    async fn on_quiesce(
        &mut self,
        _response: &response::Message,
    ) -> Result<Control, TestError> {
        match self.state.behavior {
            Behavior::ErrHandle | Behavior::ErrInit => {
                Err(TestError::Msg("boom".into()))
            }
            Behavior::Stall => {
                // A real agent would re-ask; keep the prompt legal and stall.
                self.push_user("retry")?;
                Ok(Control::Stalled)
            }
            Behavior::Complete | Behavior::Panic => {
                if self.state.turns_left <= 1 {
                    if self.state.behavior == Behavior::Panic {
                        panic!("agent panicked mid-session");
                    }
                    Ok(Control::Done(Outcome::Complete))
                } else {
                    self.state.turns_left -= 1;
                    self.push_user("next")?;
                    Ok(Control::Continue)
                }
            }
        }
    }
}

fn agent(behavior: Behavior, turns_left: usize) -> TestAgent {
    TestAgent::new(
        AgentId::new(),
        TestState {
            behavior,
            turns_left,
            poison: None,
        },
        "",
    )
    .unwrap()
}

/// A [`TestAgent`] requesting a batch-capable model, so it negotiates onto the
/// round-major path.
fn batch_agent(behavior: Behavior, turns_left: usize) -> TestAgent {
    let mut a = agent(behavior, turns_left);
    a.model = model_info(true);
    a
}

/// A [`TestAgent`] requesting the named (non-batch) model. Both the negotiation
/// request and the prompt carry the id, upholding the reactor's invariant that
/// the prompt's model matches the negotiated one.
fn named_agent(name: &str, behavior: Behavior, turns_left: usize) -> TestAgent {
    let mut a = agent(behavior, turns_left);
    a.model = model_info_named(name, false);
    a.prompt.model = a.model.id.clone();
    a
}

/// The round-major counterpart of [`named_agent`]: requests the named model
/// *with* the batch capability, so it negotiates onto the batch path.
fn named_batch_agent(
    name: &str,
    behavior: Behavior,
    turns_left: usize,
) -> TestAgent {
    let mut a = named_agent(name, behavior, turns_left);
    a.model = model_info_named(name, true);
    a
}

/// The default-id [`ModelInfo`] the shared fixtures request —
/// [`model_info_named`] under the [`Model`](misanthropic::model::Model)
/// `Default` id every [`agent`] / [`batch_agent`] and mock transport shares.
fn model_info(batch: bool) -> ModelInfo {
    ModelInfo {
        id: misanthropic::model::Model::default(),
        ..model_info_named("test-model", batch)
    }
}

/// A [`ModelInfo`] with the given wire id, requesting (or not) the batch
/// capability — the id and that capability are the only fields the interim
/// negotiation reads.
fn model_info_named(name: &str, batch: bool) -> ModelInfo {
    use misanthropic::model::{Capabilities, Kind};
    let mut capabilities = Capabilities::default();
    capabilities.batch = batch.into();
    ModelInfo {
        id: name.to_owned().into(),
        display_name: name.to_owned().into(),
        capabilities,
        max_input_tokens: 0,
        max_tokens: 0,
        kind: Kind::Model,
        created_at: std::time::SystemTime::UNIX_EPOCH,
    }
}

/// The [`Models`](misanthropic::model::Models) every mock transport offers: one
/// batch-capable model that [`satisfies`](ModelInfo::satisfies) both the plain
/// and batch [`model_info`] an agent requests, so negotiation routes rather than
/// rejects.
fn offered_models() -> misanthropic::model::Models {
    [model_info(true)].into_iter().collect()
}

// ---------------------------------------------------------------------------
// In-memory store
// ---------------------------------------------------------------------------

/// A save's id and the base it was given
type BaseSeen = (AgentId, Option<u64>);

#[derive(Default, Clone)]
pub(crate) struct MemStore {
    pub(crate) map: Arc<Mutex<HashMap<AgentId, serde_json::Value>>>,
    /// Each agent's version: saves so far
    versions: Arc<Mutex<HashMap<AgentId, u64>>>,
    /// The base every save was given, in order
    bases_seen: Arc<Mutex<Vec<BaseSeen>>>,
}

#[async_trait::async_trait]
impl Storage for MemStore {
    type Error = TestError;
    type Version = u64;

    async fn save_raw(
        &mut self,
        id: AgentId,
        value: serde_json::Value,
        base: Option<&u64>,
    ) -> Result<Option<u64>, TestError> {
        self.bases_seen.lock().unwrap().push((id, base.cloned()));
        self.map.lock().unwrap().insert(id, value);
        let mut versions = self.versions.lock().unwrap();
        let v = versions.entry(id).or_insert(0);
        *v += 1;
        Ok(Some(*v))
    }

    async fn load_raw(
        &self,
        id: AgentId,
    ) -> Result<Loaded<serde_json::Value, u64>, TestError> {
        match self.map.lock().unwrap().get(&id) {
            Some(value) => Ok(Loaded {
                value: serde_json::from_value(value.clone())?,
                base: self.versions.lock().unwrap().get(&id).copied(),
            }),
            None => Err(AgentNotFound(id).into()),
        }
    }
}

/// A store that overrides `save_all_raw` (as a SQL backend would, with one
/// query) and records how it was called.
#[derive(Default, Clone)]
struct BulkStore {
    map: Arc<Mutex<HashMap<AgentId, serde_json::Value>>>,
    bulk_calls: Arc<AtomicUsize>,
    last_batch: Arc<Mutex<usize>>,
}

#[async_trait::async_trait]
impl Storage for BulkStore {
    type Error = TestError;
    type Version = NoVersion;

    async fn save_raw(
        &mut self,
        id: AgentId,
        value: serde_json::Value,
        _base: Option<&NoVersion>,
    ) -> Result<Option<NoVersion>, TestError> {
        self.map.lock().unwrap().insert(id, value);
        Ok(None)
    }

    async fn load_raw(
        &self,
        id: AgentId,
    ) -> Result<Loaded<serde_json::Value, NoVersion>, TestError> {
        match self.map.lock().unwrap().get(&id) {
            Some(value) => Ok(Loaded {
                value: serde_json::from_value(value.clone())?,
                base: None,
            }),
            None => Err(AgentNotFound(id).into()),
        }
    }

    async fn save_all_raw<It>(
        &mut self,
        items: It,
    ) -> Result<Saved<NoVersion>, SaveError<TestError, NoVersion>>
    where
        It: ExactSizeIterator<
                Item = (AgentId, serde_json::Value, Option<NoVersion>),
            > + Send,
    {
        self.bulk_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_batch.lock().unwrap() = items.len();
        let mut map = self.map.lock().unwrap();
        let mut saved = Saved::new();
        for (id, value, _) in items {
            map.insert(id, value);
            saved.insert(id, None);
        }
        Ok(saved)
    }
}

// ---------------------------------------------------------------------------
// Mock transport: hands out a scripted response per `infer`, popping in order.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockInference {
    /// Responses handed out one per `infer`, in order. Draining it dry panics —
    /// an over-long drive loop should fail loudly, not silently `EndTurn`.
    script: Mutex<VecDeque<response::Message>>,
    /// What `Inference::quirks` reports, for handshake tests.
    quirks: Quirks,
}

impl MockInference {
    /// A mock whose `infer` returns `messages` in order, one per call.
    fn scripted(messages: impl IntoIterator<Item = response::Message>) -> Self {
        Self {
            script: Mutex::new(messages.into_iter().collect()),
            ..Default::default()
        }
    }

    /// `n` plain `EndTurn` responses — for drives whose content doesn't matter,
    /// only that inference is available for `n` rounds.
    fn end_turns(n: usize) -> Self {
        Self::scripted((0..n).map(|_| message(StopReason::EndTurn)))
    }
}

/// The wire string for a [`StopReason`], for building response fixtures.
fn stop_str(stop: StopReason) -> &'static str {
    match stop {
        StopReason::EndTurn => "end_turn",
        StopReason::PauseTurn => "pause_turn",
        StopReason::ToolUse => "tool_use",
        StopReason::MaxTokens => "max_tokens",
        StopReason::StopSequence => "stop_sequence",
        StopReason::Refusal => "refusal",
        StopReason::ModelContextWindowExceeded => {
            "model_context_window_exceeded"
        }
        StopReason::SchemaEnforcementFailed => "schema_enforcement_failed",
        other => panic!("no wire string here for {other:?}: add it"),
    }
}

fn message(stop: StopReason) -> response::Message {
    let stop = stop_str(stop);
    serde_json::from_value(serde_json::json!({
        "id": "msg_test",
        "role": "assistant",
        "content": [{ "type": "text", "text": "ok" }],
        "model": "claude-3-5-haiku-latest",
        "stop_reason": stop,
        "stop_sequence": null,
    }))
    .expect("valid response::Message fixture")
}

/// A realistic `pause_turn`: a partial assistant turn whose tail is the
/// `server_tool_use` block the API is still working on. The block is what
/// makes the turn seatable — misanthropic allows two adjacent assistant turns
/// only when the first carries one — so a plain-text fixture would test a
/// shape the API never actually sends.
fn paused_message() -> response::Message {
    serde_json::from_value(serde_json::json!({
        "id": "msg_test",
        "role": "assistant",
        "content": [
            { "type": "text", "text": "Let me look that up." },
            {
                "type": "server_tool_use",
                "id": "srvtoolu_test",
                "name": "web_search",
                "input": { "query": "agora governance" },
            },
        ],
        "model": "claude-3-5-haiku-latest",
        "stop_reason": "pause_turn",
        "stop_sequence": null,
    }))
    .expect("valid paused response::Message fixture")
}

/// The reply that resumes [`paused_message`]: it opens with the result of
/// the server tool that was working, then finishes the turn. A finished turn
/// that left that call unanswered would not be used ([`Unused`]).
///
/// [`Unused`]: crate::reactor::Unused
fn resumed_message() -> response::Message {
    serde_json::from_value(serde_json::json!({
        "id": "msg_test",
        "role": "assistant",
        "content": [
            {
                "type": "web_search_tool_result",
                "tool_use_id": "srvtoolu_test",
                "content": [],
            },
            { "type": "text", "text": "ok" },
        ],
        "model": "claude-3-5-haiku-latest",
        "stop_reason": "end_turn",
        "stop_sequence": null,
    }))
    .expect("valid resumed response::Message fixture")
}

#[async_trait::async_trait]
impl Inference for MockInference {
    type Error = TestError;

    async fn infer<P>(&self, _prompt: P) -> Result<response::Message, TestError>
    where
        P: Serialize + Send,
    {
        Ok(self.script.lock().unwrap().pop_front().expect(
            "mock inference script exhausted: more infer calls than scripted",
        ))
    }

    async fn infer_batch<P>(
        &self,
        prompts: &[&P],
    ) -> Result<Vec<Result<response::Message, TestError>>, TestError>
    where
        P: Serialize + Send + Sync,
    {
        Ok(prompts
            .iter()
            .map(|_| Ok(message(StopReason::EndTurn)))
            .collect())
    }

    async fn models(&self) -> Result<misanthropic::model::Models, TestError> {
        Ok(offered_models())
    }

    fn quirks(&self) -> Quirks {
        self.quirks
    }
}

// ---------------------------------------------------------------------------
// A recording batch transport, so the round-major test can read per-round batch
// sizes after the cohort is moved into the reactor.
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
struct SharedSizes(Arc<Mutex<Vec<usize>>>);

impl SharedSizes {
    fn get(&self) -> Vec<usize> {
        self.0.lock().unwrap().clone()
    }
}

struct RecordingBatch {
    sizes: SharedSizes,
}

#[async_trait::async_trait]
impl Inference for RecordingBatch {
    type Error = TestError;

    async fn infer<P>(&self, _prompt: P) -> Result<response::Message, TestError>
    where
        P: Serialize + Send,
    {
        Ok(message(StopReason::EndTurn))
    }

    async fn infer_batch<P>(
        &self,
        prompts: &[&P],
    ) -> Result<Vec<Result<response::Message, TestError>>, TestError>
    where
        P: Serialize + Send + Sync,
    {
        self.sizes.0.lock().unwrap().push(prompts.len());
        Ok(prompts
            .iter()
            .map(|_| Ok(message(StopReason::EndTurn)))
            .collect())
    }

    async fn models(&self) -> Result<misanthropic::model::Models, TestError> {
        Ok(offered_models())
    }
}

// ---------------------------------------------------------------------------
// A transport that records *both* per-round batch sizes and single-prompt infer
// calls, so a mixed-cohort run can prove each path was exercised.
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
struct MixedRecorder {
    infer_calls: Arc<AtomicUsize>,
    batch_sizes: SharedSizes,
}

#[async_trait::async_trait]
impl Inference for MixedRecorder {
    type Error = TestError;

    async fn infer<P>(&self, _prompt: P) -> Result<response::Message, TestError>
    where
        P: Serialize + Send,
    {
        self.infer_calls.fetch_add(1, Ordering::SeqCst);
        Ok(message(StopReason::EndTurn))
    }

    async fn infer_batch<P>(
        &self,
        prompts: &[&P],
    ) -> Result<Vec<Result<response::Message, TestError>>, TestError>
    where
        P: Serialize + Send + Sync,
    {
        self.batch_sizes.0.lock().unwrap().push(prompts.len());
        Ok(prompts
            .iter()
            .map(|_| Ok(message(StopReason::EndTurn)))
            .collect())
    }

    async fn models(&self) -> Result<misanthropic::model::Models, TestError> {
        Ok(offered_models())
    }
}

// ---------------------------------------------------------------------------
// A multi-model transport: offers a caller-chosen model list and records the
// wire `model` id of every incoming prompt — sequential calls and batch rounds
// separately — so a mixed-model cohort can prove per-agent routing.
// ---------------------------------------------------------------------------

/// The `model` id of a serialized prompt, read off the wire shape — the same
/// field a real endpoint would route on.
fn wire_model<P: Serialize + ?Sized>(prompt: &P) -> String {
    serde_json::to_value(prompt).expect("prompt serializes")["model"]
        .as_str()
        .expect("prompt carries a string model id")
        .to_owned()
}

#[derive(Clone)]
struct ModelRecorder {
    offered: misanthropic::model::Models,
    /// The wire `model` of each sequential `infer` prompt, in call order.
    seq: Arc<Mutex<Vec<String>>>,
    /// The wire `model`s of each `infer_batch` round, in round order.
    rounds: Arc<Mutex<Vec<Vec<String>>>>,
}

impl ModelRecorder {
    /// A recorder whose `models()` probe offers exactly `models`.
    fn offering(models: impl IntoIterator<Item = ModelInfo>) -> Self {
        Self {
            offered: models.into_iter().collect(),
            seq: Arc::default(),
            rounds: Arc::default(),
        }
    }

    fn seq_models(&self) -> Vec<String> {
        self.seq.lock().unwrap().clone()
    }

    fn round_models(&self) -> Vec<Vec<String>> {
        self.rounds.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl Inference for ModelRecorder {
    type Error = TestError;

    async fn infer<P>(&self, prompt: P) -> Result<response::Message, TestError>
    where
        P: Serialize + Send,
    {
        self.seq.lock().unwrap().push(wire_model(&prompt));
        Ok(message(StopReason::EndTurn))
    }

    async fn infer_batch<P>(
        &self,
        prompts: &[&P],
    ) -> Result<Vec<Result<response::Message, TestError>>, TestError>
    where
        P: Serialize + Send + Sync,
    {
        self.rounds
            .lock()
            .unwrap()
            .push(prompts.iter().map(|p| wire_model(*p)).collect());
        Ok(prompts
            .iter()
            .map(|_| Ok(message(StopReason::EndTurn)))
            .collect())
    }

    async fn models(&self) -> Result<misanthropic::model::Models, TestError> {
        Ok(self.offered.clone())
    }
}

// ---------------------------------------------------------------------------
// A store that commits a prefix of a bulk save and then fails — the streaming
// (non-transactional) case the partial-save reporting exists for.
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
struct PartialStore {
    map: Arc<Mutex<HashMap<AgentId, serde_json::Value>>>,
    /// Saves left before the store fails, across all calls.
    budget: Arc<AtomicUsize>,
}

impl PartialStore {
    fn commit(commit: usize) -> Self {
        Self {
            budget: Arc::new(AtomicUsize::new(commit)),
            ..Default::default()
        }
    }
}

/// Only `save_raw` is overridden: the default `save_all_raw` loops it and
/// reports the prefix that committed.
#[async_trait::async_trait]
impl Storage for PartialStore {
    type Error = TestError;
    type Version = NoVersion;

    // `fetch_update` is `try_update` from Rust 1.99, which 1.98 lacks
    #[allow(deprecated)]
    async fn save_raw(
        &mut self,
        id: AgentId,
        value: serde_json::Value,
        _base: Option<&NoVersion>,
    ) -> Result<Option<NoVersion>, TestError> {
        if self
            .budget
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                n.checked_sub(1)
            })
            .is_err()
        {
            return Err(TestError::Msg("out of space".into()));
        }
        self.map.lock().unwrap().insert(id, value);
        Ok(None)
    }

    async fn load_raw(
        &self,
        id: AgentId,
    ) -> Result<Loaded<serde_json::Value, NoVersion>, TestError> {
        match self.map.lock().unwrap().get(&id) {
            Some(value) => Ok(Loaded {
                value: serde_json::from_value(value.clone())?,
                base: None,
            }),
            None => Err(AgentNotFound(id).into()),
        }
    }
}

// ---------------------------------------------------------------------------
// A transport whose `models()` probe fails before succeeding — the flaky
// endpoint a run must survive without dropping the cohort.
// ---------------------------------------------------------------------------

struct FlakyModels {
    /// `models()` calls left to fail before the probe succeeds.
    failures_left: AtomicUsize,
}

impl FlakyModels {
    fn failing(n: usize) -> Self {
        Self {
            failures_left: AtomicUsize::new(n),
        }
    }
}

#[async_trait::async_trait]
impl Inference for FlakyModels {
    type Error = TestError;

    // `fetch_update` is `try_update` from Rust 1.99, which 1.98 lacks
    #[allow(deprecated)]
    async fn infer<P>(&self, _prompt: P) -> Result<response::Message, TestError>
    where
        P: Serialize + Send,
    {
        Ok(message(StopReason::EndTurn))
    }

    // `fetch_update` is `try_update` from Rust 1.99, which 1.98 lacks
    #[allow(deprecated)]
    async fn models(&self) -> Result<misanthropic::model::Models, TestError> {
        let failing = self
            .failures_left
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                n.checked_sub(1)
            })
            .is_ok();
        if failing {
            Err(TestError::Transient(Duration::from_millis(1)))
        } else {
            Ok(offered_models())
        }
    }
}

// ---------------------------------------------------------------------------
// A sequential transport whose `infer` fails transiently (with a retry hint)
// `failures_left` times before succeeding — exercises the drive's inference
// retry loop.
// ---------------------------------------------------------------------------

struct FlakyInfer {
    /// `infer` calls left to fail before responses flow.
    failures_left: AtomicUsize,
    /// Total `infer` calls, for asserting the retry count.
    calls: Arc<AtomicUsize>,
    /// Fail as unreachable rather than transient
    unreachable: bool,
}

impl FlakyInfer {
    fn failing(n: usize) -> Self {
        Self {
            failures_left: AtomicUsize::new(n),
            calls: Arc::default(),
            unreachable: false,
        }
    }

    /// `n` failures to reach the endpoint, then responses
    fn unreachable(n: usize) -> Self {
        Self {
            unreachable: true,
            ..Self::failing(n)
        }
    }
}

#[async_trait::async_trait]
impl Inference for FlakyInfer {
    type Error = TestError;

    // `fetch_update` is `try_update` from Rust 1.99, which 1.98 lacks
    #[allow(deprecated)]
    async fn infer<P>(&self, _prompt: P) -> Result<response::Message, TestError>
    where
        P: Serialize + Send,
    {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let failing = self
            .failures_left
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                n.checked_sub(1)
            })
            .is_ok();
        if failing && self.unreachable {
            Err(TestError::Unreachable)
        } else if failing {
            Err(TestError::Transient(Duration::from_millis(1)))
        } else {
            Ok(message(StopReason::EndTurn))
        }
    }

    async fn models(&self) -> Result<misanthropic::model::Models, TestError> {
        Ok(offered_models())
    }
}

// ---------------------------------------------------------------------------
// A batch transport whose whole submission fails (transiently) — the
// dead-transport case whose collateral must be attributed to every live agent.
// ---------------------------------------------------------------------------

struct DeadBatch;

#[async_trait::async_trait]
impl Inference for DeadBatch {
    type Error = TestError;

    async fn infer<P>(&self, _prompt: P) -> Result<response::Message, TestError>
    where
        P: Serialize + Send,
    {
        Ok(message(StopReason::EndTurn))
    }

    async fn infer_batch<P>(
        &self,
        _prompts: &[&P],
    ) -> Result<Vec<Result<response::Message, TestError>>, TestError>
    where
        P: Serialize + Send + Sync,
    {
        Err(TestError::Transient(Duration::from_millis(1)))
    }

    async fn models(&self) -> Result<misanthropic::model::Models, TestError> {
        Ok(offered_models())
    }
}

// ---------------------------------------------------------------------------
// A batch transport that fails every item, either fatally (no retry hint) or
// transiently (with one), to exercise per-item retry classification.
// ---------------------------------------------------------------------------

struct FailingBatch {
    calls: Arc<AtomicUsize>,
    fatal: bool,
}

#[async_trait::async_trait]
impl Inference for FailingBatch {
    type Error = TestError;

    async fn infer<P>(&self, _prompt: P) -> Result<response::Message, TestError>
    where
        P: Serialize + Send,
    {
        Ok(message(StopReason::EndTurn))
    }

    async fn infer_batch<P>(
        &self,
        prompts: &[&P],
    ) -> Result<Vec<Result<response::Message, TestError>>, TestError>
    where
        P: Serialize + Send + Sync,
    {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(prompts
            .iter()
            .map(|_| {
                Err(if self.fatal {
                    TestError::Msg("fatal".into())
                } else {
                    TestError::Transient(Duration::from_millis(1))
                })
            })
            .collect())
    }

    async fn models(&self) -> Result<misanthropic::model::Models, TestError> {
        Ok(offered_models())
    }
}

/// The refusal alert quotes the end of the last message, cut on a char
/// boundary, so the operator sees what the model was answering.
#[test]
fn prompt_tail_keeps_the_end_on_a_char_boundary() {
    use misanthropic::prompt::message::Role;

    let mut prompt = misanthropic::prompt::Prompt::default();
    assert_eq!(super::prompt_tail(&prompt), "");

    prompt
        .push_message((Role::User, format!("{}THE END", "é".repeat(3000))))
        .unwrap();
    let tail = super::prompt_tail(&prompt);
    assert!(tail.starts_with("[…] "), "{tail}");
    assert!(tail.ends_with("THE END"), "{tail}");
    assert!(tail.len() <= 2000 + "[…] ".len());
}

/// Usage events carry the wire name of the stop reason, not `Some(ToolUse)`.
#[test]
fn stop_reason_logs_as_its_wire_name() {
    let response =
        |stop: serde_json::Value| -> misanthropic::response::Message {
            serde_json::from_value(serde_json::json!({
                "id": "msg_test",
                "role": "assistant",
                "content": [],
                "model": "test",
                "stop_reason": stop,
                "stop_sequence": null,
            }))
            .unwrap()
        };
    assert_eq!(
        super::stop_reason_str(&response("tool_use".into())),
        "tool_use"
    );
    assert_eq!(
        super::stop_reason_str(&response("refusal".into())),
        "refusal"
    );
    assert_eq!(
        super::stop_reason_str(&response(serde_json::Value::Null)),
        "none"
    );
}
