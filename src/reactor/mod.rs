//! A [`Reactor`] runs [`Agent`]s to completion by scheduling agentic tasks and
//! submitting prompts to [`Inference`] engines. Each agent persists in a
//! [`Storage`] implementation (disk, sql, etc) as its session ends.
//!
//! All traits, [`Agent`], [`Inference`] and [`Storage`] all have an associated
//! [`Error`] type requiring [`RetryAfter`] be implemented so 429, 529 and more
//! can be handled.
//!
//! The top-level to handle this, but not required, is an [`Orchestrator`] that
//! runs all the reactors concurrently, collecting their [`Report`]s into an
//! [`OrchestratorReport`] keyed by [`ReactorId`].

use futures::StreamExt;
use misanthropic::model::{ModelInfo, Models};
use misanthropic::prompt::Prompt;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

mod agent;
pub use agent::cache;
#[cfg(feature = "seed")]
pub use agent::seed;
pub use agent::{
    Agent, Control, Epilogue, Outcome, SessionFailure, State, Unused,
    default_handle, seat_assistant, seat_unused_note, seat_unused_reply,
    seat_user,
};

mod backend;
pub use backend::{
    AgentNotFound, Inference, Loaded, NoVersion, SaveError, Saved, Storage,
};

#[cfg(feature = "fs-storage")]
pub mod storage;
#[cfg(feature = "fs-storage")]
pub use storage::FsStorage;
#[cfg(feature = "fs-storage")]
pub mod journal;
#[cfg(feature = "fs-storage")]
pub use journal::SessionJournal;

#[cfg(feature = "schemars")]
pub mod ask;
pub mod gauge;
pub mod inference;

pub mod stop;
pub use stop::{Stop, StopLevel};

mod orchestrator;
pub use orchestrator::{Orchestrator, OrchestratorReport};

#[cfg(feature = "client")]
pub mod anthropic;
#[cfg(feature = "client")]
pub use anthropic::Client;

use crate::ids::{AgentId, ReactorId};

#[cfg(test)]
mod tests;

/// Crate `Error` trait used for all [`Reactor`] *child* related errors. See
/// also [`ReactorError`].
pub trait Error:
    std::error::Error + Send + Sync + RetryAfter + 'static
{
}
impl<T: std::error::Error + Send + Sync + RetryAfter + 'static> Error for T {}

/// Retry classification for an [`Error`]
pub trait RetryAfter {
    /// - `None` = fatal / no retry
    /// - `Some(ZERO)` = retry immediately
    /// - `Some(d)` = retry after d
    fn retry_after(&self) -> Option<std::time::Duration> {
        None
    }

    /// Returns `true` if the [`Error`] is fatal ([`retry_after`] is `None`)
    ///
    /// [`retry_after`]: Self::retry_after
    fn is_fatal(&self) -> bool {
        self.retry_after().is_none()
    }

    /// Whether the endpoint can't serve the request right now: the
    /// connection was refused or never made, or the endpoint said it is
    /// overloaded (529). Either way the request never ran. A [`Reactor`]
    /// [holding](Reactor::with_unreachable_hold) on these retries them
    /// without limit. Other errors the server *answered* with, a 500
    /// included, never count: a request that crashes the server would
    /// otherwise crash it again each time it came back.
    fn unreachable(&self) -> bool {
        false
    }
}

// Anthropic error classification lives here rather than in
// `reactor::anthropic` because that module is gated on the `client`
// feature (misanthropic's HTTP client) while `crate::retry` — which
// delegates to these impls so the two cannot disagree — is gated on
// `misanthropic`. The impls need only the error *types*, which are
// available either way.
use std::time::Duration;

const COURTESY_BACKOFF: Duration = Duration::from_secs(10);

/// Is this HTTP status worth coming back for? 429 and 5xx are the
/// server telling us to wait; every other 4xx is our own request being
/// wrong, and repeating it verbatim cannot fix it.
fn status_is_transient(status: u16) -> bool {
    status == 429 || status >= 500
}

// Forward the `Retry-After` Anthropic sends on 429/529, and treat the
// transient *classes* as retryable even when no header arrives — the
// reactor has no other retry mechanism, so anything left `None` here is
// a per-agent failure with no reschedule and, on the batch path, no
// re-batch. That is how a single edge 503 failed 27 of 30 agents on
// 2026-08-21: `NonJsonResponse` was fatal, so nobody re-batched.
//
// Deliberately *not* blanket-retryable: a malformed request, a bad key,
// or an unparseable body will read the same on the tenth attempt.
// Implemented on `AnthropicError` too, not only the outer `Error`: an
// `anyhow` chain can surface either, and classifying them in two places is
// how they drift apart.
impl RetryAfter for misanthropic::client::AnthropicError {
    fn retry_after(&self) -> Option<Duration> {
        use misanthropic::client::AnthropicError as E;

        // The server's own hint wins wherever it sent one.
        self.retry_after().or(match self {
            E::Overloaded { .. }
            | E::RateLimit { .. }
            | E::API { .. }
            | E::Timeout { .. } => Some(COURTESY_BACKOFF),
            // Unknown shapes: 5xx is the server's problem, 4xx ours.
            E::Unknown { code, .. } => code
                .filter(|c| status_is_transient(c.get()))
                .map(|_| COURTESY_BACKOFF),
            E::InvalidRequest { .. }
            | E::Authentication { .. }
            | E::Billing { .. }
            | E::Permission { .. }
            | E::NotFound { .. }
            | E::RequestTooLarge { .. } => None,
            // A kind of error this release doesn't know: not retried on a
            // guess. The server's own hint, above, still wins, and the
            // error reaches the caller as a failure either way
            _ => None,
        })
    }
}

impl RetryAfter for misanthropic::client::Error {
    fn retry_after(&self) -> Option<Duration> {
        use misanthropic::client::Error;

        match self {
            Error::Anthropic(e) => RetryAfter::retry_after(e),
            // An edge or proxy answered instead of the API — HTML, a
            // plaintext gateway notice, a challenge page. The status is
            // still meaningful, so classify on it rather than guessing.
            Error::NonJsonResponse { status, .. } => {
                status_is_transient(*status).then_some(COURTESY_BACKOFF)
            }
            // Connection reset, DNS blip, TLS hiccup.
            Error::HTTP(_) => Some(COURTESY_BACKOFF),
            // Ours, or a server misbehaving in a way retrying won't fix.
            // `RemovedParameter` was refused before it was sent: the same
            // request is refused again.
            Error::Parse(_)
            | Error::UnexpectedResponse { .. }
            | Error::RemovedParameter(_) => None,
            // A kind of error this release doesn't know: not retried on a
            // guess. It reaches the caller as a failure
            _ => None,
        }
    }

    /// A failure to connect (refused, or timed out before a connection was
    /// made), or the endpoint answering 529 overloaded. A reset
    /// mid-response may have been the request's own doing, so it isn't one.
    /// A 529 is the server saying "busy, come back": blallama answers it
    /// while a turn abandoned by a disconnected client is still generating,
    /// which can run longer than the whole retry budget (2026-10-08, a
    /// runner restart cut off a Qwen 3.8 turn and failed the next sessions).
    fn unreachable(&self) -> bool {
        match self {
            Self::HTTP(e) => e.is_connect(),
            Self::Anthropic(e) => {
                matches!(
                    e,
                    misanthropic::client::AnthropicError::Overloaded { .. }
                )
            }
            _ => false,
        }
    }
}

/// Something went wrong in the [`Agent`] [`Reactor`]
#[derive(Debug, thiserror::Error)]
pub enum ReactorError<I: Inference, S: Storage, A: Agent> {
    #[error("inference: {0}")]
    InferenceError(I::Error),
    #[error("agent: {0}")]
    AgentError(A::Error),
    #[error("storage: {0}")]
    StorageError(S::Error),
    /// One error's data attributed to many agents at once (a whole batch
    /// submission failing) — pre-projected to [`ErrorReport`] because source
    /// errors aren't `Clone`
    #[error("{}", .0.message)]
    Shared(ErrorReport),
}

impl<I: Inference, S: Storage, A: Agent> ReactorError<I, S, A> {
    /// Which reactor operation it came from — the [`ErrorKind`] projection
    pub fn kind(&self) -> ErrorKind {
        match self {
            ReactorError::InferenceError(_) => ErrorKind::Inference,
            ReactorError::AgentError(_) => ErrorKind::Agent,
            ReactorError::StorageError(_) => ErrorKind::Storage,
            ReactorError::Shared(report) => report.kind,
        }
    }
}

impl<I: Inference, S: Storage, A: Agent> RetryAfter for ReactorError<I, S, A> {
    fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            ReactorError::InferenceError(e) => e.retry_after(),
            ReactorError::AgentError(e) => e.retry_after(),
            ReactorError::StorageError(e) => e.retry_after(),
            ReactorError::Shared(report) => report.retry_after,
        }
    }

    fn unreachable(&self) -> bool {
        match self {
            ReactorError::InferenceError(e) => e.unreachable(),
            ReactorError::AgentError(e) => e.unreachable(),
            ReactorError::StorageError(e) => e.unreachable(),
            ReactorError::Shared(_) => false,
        }
    }
}

/// An [`Agent`] whose session ended, for [`persist_all`](Reactor::persist_all)
struct Persist<I: Inference, S: Storage, A: Agent> {
    agent: A,
    result: Result<Outcome, ReactorError<I, S, A>>,
    /// Already committed by [`settle`](Reactor::settle); `persist_all` skips it
    saved: bool,
    /// The session began. One that didn't (the run was stopping) is neither
    /// saved nor counted: the agent goes back to the reactor's queue.
    started: bool,
    /// [`Agent::on_init`] succeeded. One whose start failed is never saved
    initialized: bool,
}

impl<I: Inference, S: Storage, A: Agent> Persist<I, S, A> {
    /// An agent whose session the stopping run never began
    fn unstarted(agent: A) -> Self {
        Self {
            agent,
            result: Ok(Outcome::Failed),
            saved: false,
            started: false,
            initialized: false,
        }
    }
}

/// How a drive ended besides its result, for `settle`
#[derive(Debug, Clone, Copy, Default)]
struct Drive {
    /// On the stall cap
    stalled: bool,
    /// Asked to close by [`Agent::on_stop`]: the run was stopping
    stopped: bool,
    /// [`Agent::on_init`] succeeded
    initialized: bool,
}

/// [`Storage`] shared by the two run-paths, so each agent saves as it finishes
type SharedStorage<'a, S> = futures::lock::Mutex<Store<'a, S>>;

/// A [`Storage`] and each agent's base, carried from load to save
struct Store<'a, S: Storage> {
    storage: &'a mut S,
    bases: &'a mut BTreeMap<AgentId, S::Version>,
}

impl<S: Storage> Store<'_, S> {
    /// Save against the agent's base, and keep the new one
    async fn save(
        &mut self,
        id: AgentId,
        value: serde_json::Value,
    ) -> Result<(), S::Error> {
        let new = self
            .storage
            .save_raw(id, value, self.bases.get(&id))
            .await?;
        set_base(self.bases, id, new);
        Ok(())
    }
}

/// Keep `base` as `id`'s, or forget it
fn set_base<V>(bases: &mut BTreeMap<AgentId, V>, id: AgentId, base: Option<V>) {
    match base {
        Some(base) => bases.insert(id, base),
        None => bases.remove(&id),
    };
}

/// How a session ended, for the `session_finished` event
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Complete,
    Failed,
    /// Gave up after [`Reactor::MAX_STALLS`] rounds (an [`Outcome::Failed`])
    Stalled,
    Error,
}

impl Ending {
    fn of<E>(result: &Result<Outcome, E>, stalled: bool) -> Self {
        match result {
            Err(_) => Ending::Error,
            Ok(_) if stalled => Ending::Stalled,
            Ok(Outcome::Complete) => Ending::Complete,
            Ok(Outcome::Failed) => Ending::Failed,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Ending::Complete => "complete",
            Ending::Failed => "failed",
            Ending::Stalled => "stalled",
            Ending::Error => "error",
        }
    }
}

/// When a session started, for the `session_finished` event
#[derive(Debug, Clone, Copy)]
struct Started {
    at: chrono::DateTime<chrono::Utc>,
    instant: std::time::Instant,
}

impl Started {
    fn now() -> Self {
        Self {
            at: chrono::Utc::now(),
            instant: std::time::Instant::now(),
        }
    }
}

/// How many consecutive batch-item failures (canceled / expired / errored
/// results, which never reach the agent's `handle` and so never charge its own
/// budget) one agent may accrue on the round-major path before the reactor gives
/// up on it. Without this, an item that always errors would re-batch forever.
const MAX_BATCH_ITEM_RETRIES: usize = 3;

/// How many times one turn's inference may be retried on the agent-major
/// path when the error advertises a wait ([`RetryAfter`]) before the agent
/// fails. Waits scale linearly with the attempt, so a 10s hint costs at most
/// 10+20+30+40+50s before giving up.
pub(crate) const MAX_INFER_RETRIES: u32 = 5;

/// What [`negotiate`] decided for an agent: which run-path (borrowing the
/// negotiated offered [`ModelInfo`], for [`Agent::on_admit`]), or rejection.
enum Admission<'a> {
    /// Run on the round-major batch path.
    Batch(&'a ModelInfo),
    /// Run on the agent-major sequential path.
    Sequential(&'a ModelInfo),
    /// The endpoint can't satisfy the agent's requested capabilities.
    Rejected,
}

/// Negotiate an agent's requested [`ModelInfo`] against what the endpoint
/// `offered` ([`Inference::models`]), deciding its run-path.
fn negotiate<'a>(offered: &'a Models, requested: &ModelInfo) -> Admission<'a> {
    let batch = requested.capabilities.batch.supported;

    for model in offered.iter() {
        if model.satisfies(requested) {
            if batch {
                return Admission::Batch(model);
            } else {
                return Admission::Sequential(model);
            }
        }
    }

    Admission::Rejected
}

/// An `Reactor` is an engine in an [`Orchestrator`] that drives [`Agent`]s
///
/// - A `Reactor` is Default when I and S are Default
/// - A `Reactor` implementing Default can be collected from an iterable of
///   anything that converts Into<A>. A From implementation also exists in this
///   case.
pub struct Reactor<I: Inference, S: Storage, A: Agent> {
    id: ReactorId,
    inference: I,
    storage: S,
    agents: VecDeque<A>,
    done: BTreeMap<AgentId, A>,
    failed: BTreeMap<AgentId, A>,
    errors: BTreeMap<AgentId, ReactorError<I, S, A>>,
    /// [`State`] of [`Agent`]s whose state didn't persist. Drained into
    /// [`Report::unsaved`].
    unsaved: BTreeMap<AgentId, serde_json::Value>,
    /// Each agent's [`Storage::Version`] from its load, to save against
    bases: BTreeMap<AgentId, S::Version>,
    /// [`State`] of [`Agent`]s the endpoint couldn't satisfy (see [`negotiate`]).
    /// Drained into [`Report::rejected`] so the caller can re-route them.
    rejected: BTreeMap<AgentId, serde_json::Value>,
    /// See [`with_unreachable_hold`](Self::with_unreachable_hold)
    unreachable_hold: Option<Duration>,
    /// See [`with_stop`](Self::with_stop)
    stop: Stop,
    /// Agents the last [`run`](Run::run) didn't start because it was
    /// stopping; they are back in `agents`. Reported in
    /// [`Report::unstarted`].
    unstarted: usize,
}

/// A [`Reactor`] using an [`anthropic::Client`] for [`Inference`].
#[cfg(feature = "client")]
pub type AnthropicReactor<S, A> = Reactor<anthropic::Client, S, A>;

impl<I, S, A> Default for Reactor<I, S, A>
where
    I: Inference + Default,
    S: Storage + Default,
    A: Agent,
{
    fn default() -> Self {
        Self::new(I::default(), S::default(), Vec::<A>::new())
    }
}

impl<I, S, A, Ai, As> From<As> for Reactor<I, S, A>
where
    I: Inference,
    S: Storage,
    A: Agent,
    Self: Default + FromIterator<Ai>,
    As: IntoIterator<Item = Ai>,
{
    fn from(value: As) -> Self {
        value.into_iter().collect()
    }
}

impl<I, S, A, Ai> FromIterator<Ai> for Reactor<I, S, A>
where
    I: Inference,
    S: Storage,
    Self: Default,
    Ai: Into<A>,
    A: Agent,
{
    fn from_iter<T: IntoIterator<Item = Ai>>(iter: T) -> Self {
        Self::default().with_agents(iter)
    }
}

/// Consecutive [`Stalled`](Control::Stalled) rounds before a [`Reactor`]
/// aborts an [`Agent`]
pub const MAX_STALLS: usize = 3;

impl<I: Inference, S: Storage, A: Agent> Reactor<I, S, A> {
    /// See [`MAX_STALLS`](crate::reactor::MAX_STALLS)
    pub const MAX_STALLS: usize = MAX_STALLS;

    /// Build a [`Reactor`] from [`Inference`], [`Storage`], and [`Agent`]s
    pub fn new<Ai>(
        inference: I,
        storage: S,
        agents: impl IntoIterator<Item = Ai>,
    ) -> Self
    where
        Ai: Into<A>,
    {
        Self {
            inference,
            storage,
            id: ReactorId::new(),
            agents: VecDeque::new(),
            done: BTreeMap::new(),
            failed: BTreeMap::new(),
            errors: BTreeMap::new(),
            unsaved: BTreeMap::new(),
            bases: BTreeMap::new(),
            rejected: BTreeMap::new(),
            unreachable_hold: None,
            stop: Stop::new(),
            unstarted: 0,
        }
        .with_agents(agents)
    }

    /// Hold a session while its endpoint is unreachable
    /// ([`RetryAfter::unreachable`]): retry every `every`, without limit,
    /// instead of failing the session once the retry budget is spent. A
    /// session that fails loses what it hasn't saved, a seed agent's memory
    /// rewrite included, so for a local endpoint that restarts (a deploy, a
    /// test run on the same machine) waiting it out loses nothing. Applies to
    /// the agent-major path; a batch submission is not a session.
    pub fn with_unreachable_hold(mut self, every: Duration) -> Self {
        self.unreachable_hold = Some(every);
        self
    }

    /// Stop gracefully when `stop` rises (see [`stop`](self::stop)): at
    /// [`StopLevel::Drain`] no new session starts, and at
    /// [`StopLevel::EndTurn`] each session in flight closes after its current
    /// turn ([`Agent::on_stop`]). An agent whose session never started stays
    /// seated in the reactor, unsaved, and is counted in
    /// [`Report::unstarted`]. Without one, a run never stops early.
    pub fn with_stop(mut self, stop: Stop) -> Self {
        self.stop = stop;
        self
    }

    /// The versions the agents were loaded at ([`Loaded::base`]), so
    /// each save names its parent ([`LoadedAgents::bases`])
    pub fn with_bases(
        mut self,
        bases: impl IntoIterator<Item = (AgentId, S::Version)>,
    ) -> Self {
        self.bases.extend(bases);
        self
    }

    /// Add [`Agent`]s to self.
    pub fn with_agents<Ai>(
        mut self,
        agents: impl IntoIterator<Item = Ai>,
    ) -> Self
    where
        Ai: Into<A>,
    {
        self.extend(agents);
        self
    }

    /// Extend [`Agent`]s onto self.
    pub fn extend<Ai>(&mut self, agents: impl IntoIterator<Item = Ai>)
    where
        Ai: Into<A>,
    {
        self.agents.extend(agents.into_iter().map(Into::into));
    }

    /// Generate a [`Report`] of a [`Reactor`] [`Run`] (done, failed, etc.)
    pub fn report(&self) -> Report {
        Report {
            done: self.done.len(),
            failed: self.failed.len(),
            errors: self
                .errors
                .iter()
                .map(|(id, e)| (*id, ErrorReport::from(e)))
                .collect(),
            unsaved: self.unsaved.clone(),
            unsaved_bases: self
                .unsaved
                .keys()
                .filter_map(|id| Some((*id, base_value(self.bases.get(id)?))))
                .collect(),
            bases: self
                .bases
                .iter()
                .map(|(id, base)| (*id, base_value(base)))
                .collect(),
            rejected: self.rejected.clone(),
            unstarted: self.unstarted,
        }
    }

    /// `drive_one` [`Agent`] to completion using the supplied [`Inference`]
    /// engine. [`on_teardown`](Agent::on_teardown) runs however the drive
    /// ends — a stateful tool may hold real resources — and its error never
    /// clobbers the drive's own.
    ///
    /// Returns how the drive ended (the stall cap, a stop) alongside the
    /// result.
    async fn drive_one(
        inference: &I,
        agent: &mut A,
        hold: Option<Duration>,
        stop: &Stop,
    ) -> (Result<Outcome, ReactorError<I, S, A>>, Drive) {
        let mut stopped = false;
        let mut initialized = false;
        let driven = Self::drive_inner(
            inference,
            agent,
            hold,
            stop,
            &mut stopped,
            &mut initialized,
        )
        .await;
        let stalled = matches!(driven, Ok(None));
        let driven = driven.map(|o| o.unwrap_or(Outcome::Failed));
        let teardown =
            agent.on_teardown().await.map_err(ReactorError::AgentError);
        (
            driven.and_then(|outcome| teardown.map(|()| outcome)),
            Drive {
                stalled,
                stopped,
                initialized,
            },
        )
    }

    /// Save one finished agent's state right away, so a crash later in a long
    /// run loses nothing already done, and emit its `session_finished` event.
    /// Returns whether the save committed; if not,
    /// [`persist_all`](Self::persist_all) tries again and reports. An agent
    /// whose [`on_init`](Agent::on_init) failed is not saved: its start
    /// may have refused the state it holds.
    async fn settle(
        storage: &SharedStorage<'_, S>,
        // `&mut` only because `&A` isn't `Send` across the save's await.
        agent: &mut A,
        result: &Result<Outcome, ReactorError<I, S, A>>,
        drive: Drive,
        started: Started,
    ) -> bool {
        let Drive {
            stalled,
            stopped,
            initialized,
        } = drive;
        let id = agent.id();
        let saved = match serde_json::to_value(agent.state()) {
            Ok(_) if !initialized => false,
            Ok(value) => match storage.lock().await.save(id, value).await {
                Ok(()) => true,
                Err(e) => {
                    tracing::warn!(
                        agent_id = %id,
                        error = %e,
                        "session save failed; retrying at end of run"
                    );
                    false
                }
            },
            // `persist_all` serializes again and records the error.
            Err(_) => false,
        };
        let ending = Ending::of(result, stalled);
        // However it ended, saved or not: the session is over (a save that
        // didn't commit is tried again at the run's end, and reported).
        // Before `on_saved`, so a runner's record of sessions in flight
        // ends the moment the save commits, before the session's own
        // clean-up (its journal) begins
        if let Err(e) = agent.on_settled(saved).await {
            tracing::warn!(
                agent_id = %agent.id(),
                error = %e,
                "on_settled failed"
            );
        }
        if saved && ending == Ending::Complete {
            Self::saved(agent).await;
        }
        let model = agent.prompt().model.to_string();
        let started_at = started.at.to_rfc3339();
        let duration_secs = started.instant.elapsed().as_secs_f64();
        // Anything short of complete is an ERROR the moment it happens,
        // with its cause, rather than only a line in the end-of-run report
        // (agora-agents#171: 19 sessions of a sweep died that way unseen).
        let error = match (ending, result) {
            (Ending::Complete, _) => None,
            (_, Err(e)) => Some(e.to_string()),
            (Ending::Stalled, _) => {
                Some(agent.stall_reason().unwrap_or_else(|| {
                    format!(
                        "no successful tool call in {} rounds",
                        Self::MAX_STALLS
                    )
                }))
            }
            _ => Some("the agent ended its session as failed".to_owned()),
        };
        match error {
            None => tracing::info!(
                event_type = "session_finished",
                agent_id = %id,
                model,
                outcome = ending.as_str(),
                started_at,
                duration_secs,
                saved,
                stopped,
                "session finished"
            ),
            Some(error) => tracing::error!(
                event_type = "session_finished",
                agent_id = %id,
                model,
                outcome = ending.as_str(),
                started_at,
                duration_secs,
                saved,
                stopped,
                error,
                "session finished without completing"
            ),
        }
        saved
    }

    /// [`Agent::on_saved`], for a complete session whose save committed. Its
    /// error is logged, never the session's.
    async fn saved(agent: &mut A) {
        if let Err(e) = agent.on_saved().await {
            tracing::warn!(
                agent_id = %agent.id(),
                error = %e,
                "on_saved failed after a committed save"
            );
        }
    }

    /// The init + drive loop of [`drive_one`](Self::drive_one), split out so
    /// teardown can run no matter how it ends. `None` is the stall cap.
    /// `stopped` is set once [`Agent::on_stop`] has been asked.
    ///
    /// The stop is honoured only after a first turn: a session whose stop
    /// arrived during its `on_init` still acts once, so it never closes
    /// having done nothing (its "last results" would be none).
    async fn drive_inner(
        inference: &I,
        agent: &mut A,
        hold: Option<Duration>,
        stop: &Stop,
        stopped: &mut bool,
        initialized: &mut bool,
    ) -> Result<Option<Outcome>, ReactorError<I, S, A>> {
        agent.on_init().await.map_err(ReactorError::AgentError)?;
        *initialized = true;
        let mut stalls = 0usize;
        let mut turned = false;
        loop {
            // A turn boundary: a run stopping after the turn asks the agent
            // to close, at every boundary until it has (`on_stop` is
            // idempotent), so a phase that can't close yet closes later.
            if turned && stop.ending_turns() {
                if !*stopped {
                    *stopped = true;
                    log_stopping(agent.id());
                }
                match agent.on_stop().await.map_err(ReactorError::AgentError)? {
                    Control::Done(outcome) => break Ok(Some(outcome)),
                    // Stalls are the turn's to count, not the stop's
                    Control::Continue => {}
                    // Counted, so a stalling close still ends.
                    Control::Stalled => {
                        stalls += 1;
                        if stalls >= Self::MAX_STALLS {
                            break Ok(None);
                        }
                    }
                }
            }
            agent.on_turn().await.map_err(ReactorError::AgentError)?;
            // Retry inference while the error advertises a wait (a 429/529
            // with — or courtesy-defaulted to — a backoff), scaling the wait
            // linearly per attempt. Fatal errors and exhausted budgets
            // surface immediately. An unreachable endpoint, when holding,
            // is waited out without spending the budget.
            let mut attempt: u32 = 0;
            let mut held: u32 = 0;
            // A request the agent may abandon on a stop (an optional
            // question after its essential work): not waited for once the
            // run ends its turns (0.193.1)
            let abandonable = agent.abandonable_on_stop();
            let response = loop {
                let answer = if abandonable {
                    let infer = std::pin::pin!(inference.infer(agent.prompt()));
                    let ending = std::pin::pin!(stop.until_ending_turns());
                    match futures::future::select(infer, ending).await {
                        futures::future::Either::Left((answer, _)) => {
                            Some(answer)
                        }
                        futures::future::Either::Right(((), _)) => None,
                    }
                } else {
                    Some(inference.infer(agent.prompt()).await)
                };
                let Some(answer) = answer else {
                    break None;
                };
                match answer {
                    Ok(response) => {
                        if held > 0 {
                            tracing::info!(
                                event_type = "endpoint_reachable",
                                agent_id = %agent.id(),
                                held,
                                "endpoint back; the session resumes"
                            );
                        }
                        break Some(response);
                    }
                    // A run stopping after the turn doesn't wait for the
                    // endpoint: the error goes on as it would unheld.
                    Err(e)
                        if hold.is_some()
                            && e.unreachable()
                            && !stop.ending_turns() =>
                    {
                        let every = hold.expect("checked");
                        held += 1;
                        tracing::warn!(
                            event_type = "endpoint_unreachable",
                            agent_id = %agent.id(),
                            held,
                            wait_secs = every.as_secs(),
                            error = %e,
                            "endpoint unreachable; holding the session"
                        );
                        tokio::time::sleep(every).await;
                        // Before each re-attempt, as before every infer:
                        // what arrived while held is seated now
                        agent
                            .on_turn()
                            .await
                            .map_err(ReactorError::AgentError)?;
                    }
                    Err(e) => match e.retry_after() {
                        Some(wait) if attempt < MAX_INFER_RETRIES => {
                            attempt += 1;
                            let wait = wait * attempt;
                            tracing::warn!(
                                agent_id = %agent.id(),
                                attempt,
                                wait_secs = wait.as_secs(),
                                error = %e,
                                "retryable inference error"
                            );
                            tokio::time::sleep(wait).await;
                            agent
                                .on_turn()
                                .await
                                .map_err(ReactorError::AgentError)?;
                        }
                        _ => {
                            return Err(ReactorError::InferenceError(e));
                        }
                    },
                }
            };
            let Some(response) = response else {
                // No response, so no `log_usage`: said here, so a count of
                // requests doesn't miss it
                tracing::warn!(
                    event_type = "request_abandoned_for_stop",
                    agent_id = %agent.id(),
                    model = %agent.prompt().model,
                    usage = "unknown",
                    "the run is stopping: an optional question's reply is not waited for; its \
                     usage is unknown, and the request may still be billed"
                );
                if !*stopped {
                    *stopped = true;
                    log_stopping(agent.id());
                }
                match agent
                    .abandon_on_stop()
                    .await
                    .map_err(ReactorError::AgentError)?
                {
                    Control::Done(outcome) => break Ok(Some(outcome)),
                    Control::Continue => continue,
                    Control::Stalled => {
                        stalls += 1;
                        if stalls >= Self::MAX_STALLS {
                            break Ok(None);
                        }
                        continue;
                    }
                }
            };
            log_usage(agent.id(), &response, agent.prompt());
            let model = response.model.clone();
            turned = true;
            match agent
                .handle(response)
                .await
                .map_err(ReactorError::AgentError)?
            {
                Control::Done(outcome) => break Ok(Some(outcome)),
                Control::Continue => stalls = 0,
                Control::Stalled => {
                    stalls += 1;
                    if stalls >= Self::MAX_STALLS {
                        log_stalled(
                            agent.id(),
                            &model,
                            stalls,
                            agent.stall_reason(),
                        );
                        break Ok(None);
                    }
                }
            }
        }
    }

    /// Agent-major path: drive each agent to completion, up to
    /// [`max_concurrency`](Inference::max_concurrency) in flight. One agent's
    /// failure never aborts the cohort; each agent is saved as it finishes.
    async fn run_agent_major(
        inference: &I,
        storage: &SharedStorage<'_, S>,
        agents: Vec<A>,
        hold: Option<Duration>,
        stop: &Stop,
    ) -> Vec<Persist<I, S, A>> {
        let limit = inference.max_concurrency().get();
        futures::stream::iter(agents)
            .map(|mut agent| async move {
                // Checked as the session's slot opens, not when the cohort
                // was queued.
                if stop.draining() {
                    return Persist::unstarted(agent);
                }
                let started = Started::now();
                let (result, drive) =
                    Self::drive_one(inference, &mut agent, hold, stop).await;
                let saved =
                    Self::settle(storage, &mut agent, &result, drive, started)
                        .await;
                Persist {
                    agent,
                    result,
                    saved,
                    started: true,
                    initialized: drive.initialized,
                }
            })
            .buffer_unordered(limit)
            .collect()
            .await
    }

    /// Round-major path: drive the whole cohort in lockstep, collecting each live
    /// agent's next prompt into one [`infer_batch`](Inference::infer_batch) per
    /// round and scattering the responses back. Only inference is batched;
    /// per-agent lifecycle runs sequentially. Each agent is torn down and saved
    /// in the round it leaves the cohort.
    async fn run_round_major(
        inference: &I,
        storage: &SharedStorage<'_, S>,
        mut agents: Vec<A>,
        stop: &Stop,
    ) -> Vec<Persist<I, S, A>> {
        // The cohort's sessions all begin together: draining before then,
        // none does.
        if stop.draining() {
            return agents.into_iter().map(Persist::unstarted).collect();
        }
        let started = Started::now();
        // All keyed by the agent's index in `agents` (which stays full-length).
        let mut errors: HashMap<usize, ReactorError<I, S, A>> = HashMap::new();
        // Agents that reached an outcome (Done, or stall-capped to Failed).
        let mut finished: HashMap<usize, Outcome> = HashMap::new();
        // Of those, the stall-capped ones.
        let mut stall_capped: BTreeSet<usize> = BTreeSet::new();
        // Agents torn down and saved (or save attempted), with the save result.
        let mut settled: HashMap<usize, bool> = HashMap::new();
        // Consecutive `Stalled` rounds, and consecutive per-item failures.
        let mut stalls: HashMap<usize, usize> = HashMap::new();
        let mut item_failures: HashMap<usize, usize> = HashMap::new();
        // Agents asked to close because the run is stopping (`on_stop`).
        let mut stopped: BTreeSet<usize> = BTreeSet::new();
        // Agents whose `on_init` failed: never saved.
        let mut init_failed: BTreeSet<usize> = BTreeSet::new();
        // Rounds scattered so far
        let mut rounds = 0usize;

        for (i, agent) in agents.iter_mut().enumerate() {
            if let Err(e) = agent.on_init().await {
                errors.insert(i, ReactorError::AgentError(e));
                init_failed.insert(i);
            }
        }

        // Prime the shared cache prefix once per distinct model, so the
        // very first batch reads it instead of writing it N times. Sent as
        // its own (single-submission) batch: batch prefill bills at half
        // price, and the docs' recommended batch-caching pattern is exactly
        // this — one shared-prefix request, then the rest once it lands.
        // Best-effort: a failed ping costs nothing — round 1 then writes
        // the prefix exactly as it would have without priming.
        // Collected first: holding `&A` across the await would require
        // `A: Sync` (same async_trait constraint as the batch prompt
        // collection below).
        let primes: Vec<Prompt> = {
            let mut primed: BTreeSet<String> = BTreeSet::new();
            agents
                .iter()
                .enumerate()
                .filter(|(i, _)| !errors.contains_key(i))
                .filter_map(|(_, agent)| agent.prime_prompt())
                .filter(|p| primed.insert(p.model.name().to_string()))
                .collect()
        };
        if !primes.is_empty() {
            let prompts: Vec<&Prompt> = primes.iter().collect();
            match inference.infer_batch(&prompts).await {
                Ok(_) => tracing::info!(models = primes.len(), "cache primed"),
                Err(e) => tracing::warn!(
                    error = %e,
                    "cache prime failed"
                ),
            }
        }

        // The live cohort for a round, reused across rounds.
        let mut live: Vec<usize> = Vec::new();
        loop {
            Self::settle_round_major(
                storage,
                &mut agents,
                &mut errors,
                &finished,
                &stall_capped,
                &stopped,
                &init_failed,
                &mut settled,
                started,
            )
            .await;

            live.clear();
            live.extend((0..agents.len()).filter(|i| {
                !errors.contains_key(i) && !finished.contains_key(i)
            }));
            if live.is_empty() {
                break;
            }

            // A round boundary: a run stopping after the turn asks each live
            // session to close, every round until it has, and only after a
            // first round (as on the sequential path).
            if rounds > 0 && stop.ending_turns() {
                for &i in &live {
                    if stopped.insert(i) {
                        log_stopping(agents[i].id());
                    }
                    match agents[i].on_stop().await {
                        Err(e) => {
                            errors.insert(i, ReactorError::AgentError(e));
                        }
                        Ok(Control::Done(outcome)) => {
                            finished.insert(i, outcome);
                        }
                        Ok(Control::Continue) => {}
                        Ok(Control::Stalled) => {
                            let n = stalls.entry(i).or_insert(0);
                            *n += 1;
                            if *n >= Self::MAX_STALLS {
                                finished.insert(i, Outcome::Failed);
                                stall_capped.insert(i);
                            }
                        }
                    }
                }
                live.retain(|i| {
                    !errors.contains_key(i) && !finished.contains_key(i)
                });
                if live.is_empty() {
                    continue;
                }
            }

            for &i in &live {
                if let Err(e) = agents[i].on_turn().await {
                    errors.insert(i, ReactorError::AgentError(e));
                }
            }
            live.retain(|i| !errors.contains_key(i));
            if live.is_empty() {
                continue;
            }

            // Collect prompts and submit them as one batch. A lazy `iter().map`
            // can't be used: `async_trait` boxes `infer_batch` as a `Send`
            // future, and an iterator borrowing `agents` is only `Send` if
            // `A: Sync` — which no agent is. The `Vec<&Prompt>` sidesteps that.
            let resps = {
                let prompts: Vec<&Prompt> =
                    live.iter().map(|&i| agents[i].prompt()).collect();
                match inference.infer_batch(&prompts).await {
                    Ok(resps) => resps,
                    Err(e) => {
                        // Whole submission failed — the transport is dead.
                        // Attribute it to *every* live agent (pre-projected;
                        // sources aren't `Clone`) so collateral of a dead
                        // transport stays distinguishable — and retryable —
                        // per agent.
                        let report = ErrorReport::from(
                            &ReactorError::<I, S, A>::InferenceError(e),
                        );
                        for &i in &live {
                            errors.insert(
                                i,
                                ReactorError::Shared(report.clone()),
                            );
                        }
                        break;
                    }
                }
            };

            rounds += 1;
            // Scatter: `resps` is aligned to `live` by input order.
            for (&i, resp) in live.iter().zip(resps) {
                match resp {
                    Ok(message) => {
                        item_failures.remove(&i);
                        log_usage(agents[i].id(), &message, agents[i].prompt());
                        let model = message.model.clone();
                        match agents[i].handle(message).await {
                            Err(e) => {
                                errors.insert(i, ReactorError::AgentError(e));
                            }
                            Ok(Control::Done(outcome)) => {
                                finished.insert(i, outcome);
                            }
                            Ok(Control::Continue) => {
                                stalls.remove(&i);
                            }
                            Ok(Control::Stalled) => {
                                let n = stalls.entry(i).or_insert(0);
                                *n += 1;
                                if *n >= Self::MAX_STALLS {
                                    log_stalled(
                                        agents[i].id(),
                                        &model,
                                        *n,
                                        agents[i].stall_reason(),
                                    );
                                    finished.insert(i, Outcome::Failed);
                                    stall_capped.insert(i);
                                }
                            }
                        }
                    }
                    Err(e) if e.is_fatal() => {
                        errors.insert(i, ReactorError::InferenceError(e));
                    }
                    Err(e) => {
                        // Transient per-item failure: leave the agent
                        // un-advanced so it re-batches, but cap the retries.
                        let n = item_failures.entry(i).or_insert(0);
                        *n += 1;
                        if *n >= MAX_BATCH_ITEM_RETRIES {
                            errors.insert(i, ReactorError::InferenceError(e));
                        }
                    }
                }
            }
        }

        // Whoever the loop left (a dead transport breaks out mid-round).
        Self::settle_round_major(
            storage,
            &mut agents,
            &mut errors,
            &finished,
            &stall_capped,
            &stopped,
            &init_failed,
            &mut settled,
            started,
        )
        .await;

        // Flatten to `Persist`: errored → Err; finished → Ok(outcome).
        // `persist_all` buckets, and saves whatever didn't commit, from here.
        agents
            .into_iter()
            .enumerate()
            .map(|(i, agent)| Persist {
                result: match errors.remove(&i) {
                    Some(e) => Err(e),
                    None => Ok(finished.remove(&i).unwrap_or(Outcome::Failed)),
                },
                saved: settled.get(&i).copied().unwrap_or(false),
                started: true,
                initialized: !init_failed.contains(&i),
                agent,
            })
            .collect()
    }

    /// Tear down (best-effort, without clobbering a prior error) and
    /// [`settle`](Self::settle) every round-major agent that has left the
    /// cohort since the last call.
    // The cohort's bookkeeping, one map or set per concern
    #[allow(clippy::too_many_arguments)]
    async fn settle_round_major(
        storage: &SharedStorage<'_, S>,
        agents: &mut [A],
        errors: &mut HashMap<usize, ReactorError<I, S, A>>,
        finished: &HashMap<usize, Outcome>,
        stall_capped: &BTreeSet<usize>,
        stopped: &BTreeSet<usize>,
        init_failed: &BTreeSet<usize>,
        settled: &mut HashMap<usize, bool>,
        started: Started,
    ) {
        for (i, agent) in agents.iter_mut().enumerate() {
            if settled.contains_key(&i)
                || !(errors.contains_key(&i) || finished.contains_key(&i))
            {
                continue;
            }
            if let Err(e) = agent.on_teardown().await {
                errors.entry(i).or_insert(ReactorError::AgentError(e));
            }
            let result = match errors.get(&i) {
                // Only the variant matters to `settle`; the error stays put.
                Some(e) => Err(ReactorError::Shared(ErrorReport::from(e))),
                None => Ok(finished[&i]),
            };
            let saved = Self::settle(
                storage,
                agent,
                &result,
                Drive {
                    stalled: stall_capped.contains(&i),
                    stopped: stopped.contains(&i),
                    initialized: !init_failed.contains(&i),
                },
                started,
            )
            .await;
            settled.insert(i, saved);
        }
    }

    /// Bulk save whatever [`settle`](Self::settle) didn't, then calculate done,
    /// failed, etc. for a [`Report`]. Of particular interest are the
    /// [`unsaved`](Self::unsaved).
    async fn persist_all(&mut self, agent_results: Vec<Persist<I, S, A>>) {
        // A session the stopping run never began: back in the queue, as it
        // was, unsaved and uncounted.
        let (agent_results, unstarted): (Vec<_>, Vec<_>) =
            agent_results.into_iter().partition(|p| p.started);
        self.unstarted = unstarted.len();
        self.agents.extend(unstarted.into_iter().map(|p| p.agent));
        // Serialize each snapshot once. A serialize failure is itself a storage
        // error — that agent can be neither persisted nor recovered.
        let mut values: Vec<(AgentId, serde_json::Value)> = Vec::new();
        let mut saved: BTreeSet<AgentId> = agent_results
            .iter()
            .filter(|p| p.saved)
            .map(|p| p.agent.id())
            .collect();
        // A failed start is never saved (see `settle`).
        for Persist { agent, .. } in
            agent_results.iter().filter(|p| !p.saved && p.initialized)
        {
            let id = agent.id();
            match serde_json::to_value(agent.state()) {
                Ok(v) => values.push((id, v)),
                Err(e) => {
                    self.errors.insert(
                        id,
                        ReactorError::StorageError(S::Error::from(e)),
                    );
                }
            }
        }
        let attempted: BTreeSet<AgentId> =
            values.iter().map(|(id, _)| *id).collect();

        // Persist, learning exactly which ids committed. The clone feeds the
        // save; the original is drained below into `unsaved`.
        let mut save_err = None;
        if !values.is_empty() {
            // `save_all_raw`, not `save_all`: per-agent serialize failures are
            // handled above (`save_all` aborts the whole batch — see its FIXME).
            let items: Vec<_> = values
                .iter()
                .map(|(id, v)| (*id, v.clone(), self.bases.get(id).cloned()))
                .collect();
            let committed =
                match self.storage.save_all_raw(items.into_iter()).await {
                    Ok(committed) => committed,
                    Err(SaveError { saved: some, inner }) => {
                        save_err = Some(inner);
                        some
                    }
                };
            for (id, base) in committed {
                saved.insert(id);
                set_base(&mut self.bases, id, base);
            }
        }

        // Keep the only in-memory copy of every attempted-but-uncommitted snapshot.
        for (id, value) in values {
            if !saved.contains(&id) {
                self.unsaved.insert(id, value);
            }
        }

        for Persist {
            mut agent,
            result,
            saved: settled,
            ..
        } in agent_results
        {
            let id = agent.id();
            let done =
                matches!(result, Ok(Outcome::Complete)) && saved.contains(&id);
            // `settle` already called it for a save that committed there.
            if done && !settled {
                Self::saved(&mut agent).await;
            }
            match result {
                Err(e) => {
                    self.errors.insert(id, e);
                }
                // Pin the lone store error on one clean agent that didn't commit.
                Ok(_) => {
                    if attempted.contains(&id)
                        && !saved.contains(&id)
                        && let Some(e) = save_err.take()
                    {
                        self.errors.insert(id, ReactorError::StorageError(e));
                    }
                }
            }
            if done {
                self.done.insert(id, agent);
            } else {
                self.failed.insert(id, agent);
            }
        }
    }
}

/// A base as JSON, for a [`Report`]
fn base_value<V: Serialize>(base: &V) -> serde_json::Value {
    serde_json::to_value(base).expect("a Storage::Version serializes")
}

/// What [`load_agents`] built
pub struct LoadedAgents<A: Agent, V = NoVersion> {
    pub agents: Vec<A>,
    /// For [`Reactor::with_bases`]
    pub bases: BTreeMap<AgentId, V>,
    pub failures: Vec<(AgentId, A::Error)>,
}

/// Bulk-load [`Agent`]s, cloning `context` into each construction (see
/// [`Agent::Context`]). A Deserialize failure will abort the entire batch
pub async fn load_agents<S: Storage, A: Agent>(
    storage: &S,
    context: A::Context,
    ids: impl ExactSizeIterator<Item = AgentId> + Send,
) -> Result<LoadedAgents<A, S::Version>, S::Error> {
    let raw = storage.load_all::<_, A>(ids).await?;
    let mut agents = Vec::with_capacity(raw.len());
    let mut bases = BTreeMap::new();
    let mut failures = Vec::new();
    for (id, result) in raw {
        match result {
            Ok(Loaded { value, base }) => {
                match A::new(id, value, context.clone()) {
                    Ok(agent) => {
                        agents.push(agent);
                        if let Some(base) = base {
                            bases.insert(id, base);
                        }
                    }
                    Err(e) => failures.push((id, e)),
                }
            }
            Err(e) => failures.push((
                id,
                A::Error::from(
                    Box::new(e) as Box<dyn std::error::Error + Send + Sync>
                ),
            )),
        }
    }
    Ok(LoadedAgents {
        agents,
        bases,
        failures,
    })
}

/// Which reactor operation an error came from, so a caller deciding whether to
/// retry knows *what* to retry (re-infer, re-drive, or re-save).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorKind {
    Inference,
    Agent,
    Storage,
}

/// A serializable rendering of one [`ReactorError`], flattened so it crosses the
/// `dyn Run` erasure that the orchestrator runs reactors behind. We evaluate the
/// retry classification ([`RetryAfter`]) here, while the concrete error type is
/// still known, and keep only the resulting data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorReport {
    pub kind: ErrorKind,
    /// `None` = fatal; `Some(d)` = retry after `d`. See [`RetryAfter`].
    pub retry_after: Option<std::time::Duration>,
    pub message: String,
}

impl<I: Inference, S: Storage, A: Agent> From<&ReactorError<I, S, A>>
    for ErrorReport
{
    fn from(e: &ReactorError<I, S, A>) -> Self {
        // Already projected — pass it through.
        if let ReactorError::Shared(report) = e {
            return report.clone();
        }
        ErrorReport {
            kind: e.kind(),
            retry_after: e.retry_after(),
            message: e.to_string(),
        }
    }
}

/// A report on one [`Reactor`] [`Run`]. Can be added together to combine.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub done: usize,
    pub failed: usize,
    pub errors: BTreeMap<AgentId, ErrorReport>,
    pub unsaved: BTreeMap<AgentId, serde_json::Value>,
    /// The base each [`unsaved`](Self::unsaved) snapshot is to be saved
    /// against, where its store keeps one: its `Storage::Version`, as JSON
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unsaved_bases: BTreeMap<AgentId, serde_json::Value>,
    /// Every agent's base after the run, saved or not, as JSON: what its
    /// next save names as its parent
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bases: BTreeMap<AgentId, serde_json::Value>,
    /// Snapshots of [`Agent`]s the endpoint couldn't satisfy (see [`negotiate`]),
    /// for the caller to re-route.
    #[serde(default)]
    pub rejected: BTreeMap<AgentId, serde_json::Value>,
    /// Agents whose sessions didn't start because the run was stopping
    /// ([`Reactor::with_stop`]). They stay seated in the reactor, unsaved.
    #[serde(default)]
    pub unstarted: usize,
}

impl std::ops::Add<Report> for Report {
    type Output = Report;

    fn add(mut self, rhs: Report) -> Self::Output {
        self += rhs;
        self
    }
}

impl std::ops::AddAssign<Report> for Report {
    fn add_assign(&mut self, rhs: Report) {
        self.done += rhs.done;
        self.failed += rhs.failed;
        self.errors.extend(rhs.errors);
        self.unsaved.extend(rhs.unsaved);
        self.unsaved_bases.extend(rhs.unsaved_bases);
        self.bases.extend(rhs.bases);
        self.rejected.extend(rhs.rejected);
        self.unstarted += rhs.unstarted;
    }
}

/// A whole-[`run`](Run::run) failure, type-erased to cross the `dyn Run`
/// boundary. The [`RetryAfter`] classification is evaluated before the
/// erasure, while the concrete error types are still known.
#[derive(Debug, thiserror::Error)]
#[error("{kind:?} error: {inner}")]
pub struct RunError {
    pub kind: ErrorKind,
    /// `None` = fatal; `Some(d)` = retry after `d`. See [`RetryAfter`].
    pub retry_after: Option<std::time::Duration>,
    /// The erased source.
    pub inner: anyhow::Error,
}

impl RetryAfter for RunError {
    fn retry_after(&self) -> Option<std::time::Duration> {
        self.retry_after
    }
}

impl<I, S, A> From<ReactorError<I, S, A>> for RunError
where
    I: Inference,
    S: Storage,
    A: Agent,
{
    fn from(value: ReactorError<I, S, A>) -> Self {
        let kind = value.kind();
        let retry_after = value.retry_after();
        let inner = match value {
            ReactorError::InferenceError(e) => anyhow::Error::new(e),
            ReactorError::AgentError(e) => anyhow::Error::new(e),
            ReactorError::StorageError(e) => anyhow::Error::new(e),
            ReactorError::Shared(report) => anyhow::anyhow!(report.message),
        };
        RunError {
            kind,
            retry_after,
            inner,
        }
    }
}

#[async_trait::async_trait]
pub trait Run: Send {
    /// Return the [`ReactorId`] associated with the [`Run`]
    fn id(&self) -> ReactorId;

    /// Run the reactor to completion.
    async fn run(&mut self) -> Result<Report, RunError>;
}

// The orchestrator drives reactors as `Box<dyn Run>`; keep that contract honest.
static_assertions::assert_obj_safe!(Run);

/// Agent-major (sequential) reactor: each agent runs to completion, with up to
/// [`max_concurrency`](Inference::max_concurrency) agents in flight.
#[async_trait::async_trait]
impl<I: Inference, S: Storage, A: Agent> Run for Reactor<I, S, A> {
    fn id(&self) -> ReactorId {
        self.id
    }

    async fn run(&mut self) -> Result<Report, RunError> {
        // Probe the endpoint before taking the cohort: a failed probe (e.g. a
        // transient 429) fails the run but must leave the agents seated in
        // `self.agents` so the caller can retry — some may exist nowhere else.
        let offered = self
            .inference
            .models()
            .await
            .map_err(ReactorError::<I, S, A>::InferenceError)?;

        // Negotiate each agent's requested capabilities against what the endpoint
        // offers, partitioning the cohort into the two run-paths (or rejecting).
        // Admission completes the handshake: the agent receives the negotiated
        // model and the endpoint's quirks before any inference.
        let quirks = self.inference.quirks();
        let agents = std::mem::take(&mut self.agents);
        let mut batch: Vec<A> = Vec::new();
        let mut sequential: Vec<A> = Vec::new();
        let mut rejected: Vec<A> = Vec::new();
        for mut agent in agents {
            match negotiate(&offered, &agent.model()) {
                Admission::Batch(model) => {
                    debug_assert_eq!(
                        agent.prompt().model.name(),
                        model.id.name(),
                        "prompt model diverges from the negotiated model"
                    );
                    agent.on_admit(model, &quirks);
                    batch.push(agent);
                }
                Admission::Sequential(model) => {
                    debug_assert_eq!(
                        agent.prompt().model.name(),
                        model.id.name(),
                        "prompt model diverges from the negotiated model"
                    );
                    agent.on_admit(model, &quirks);
                    sequential.push(agent);
                }
                Admission::Rejected => rejected.push(agent),
            }
        }

        // Snapshot rejected agents so the caller can re-route them — they cross
        // the `dyn Run` erasure as data, like `unsaved`.
        for agent in rejected {
            match serde_json::to_value(agent.state()) {
                Ok(value) => {
                    self.rejected.insert(agent.id(), value);
                }
                // Never silent: as on the persist path, a snapshot that can't
                // serialize is a storage error against the agent's id.
                Err(e) => {
                    self.errors.insert(
                        agent.id(),
                        ReactorError::StorageError(S::Error::from(e)),
                    );
                }
            }
        }

        // Run both paths concurrently, sharing the inference and the storage.
        // One agent's failure never aborts the cohort, and each agent is saved
        // as soon as its session ends.
        let inference = &self.inference;
        let storage = futures::lock::Mutex::new(Store {
            storage: &mut self.storage,
            bases: &mut self.bases,
        });
        let stop = &self.stop;
        let (mut to_persist, seq_persist) = futures::join!(
            Self::run_round_major(inference, &storage, batch, stop),
            Self::run_agent_major(
                inference,
                &storage,
                sequential,
                self.unreachable_hold,
                stop,
            ),
        );
        drop(storage);
        to_persist.extend(seq_persist);

        // Save whatever didn't commit as it finished, then bucket.
        self.persist_all(to_persist).await;
        Ok(self.report())
    }
}

/// The last message of `prompt`, cut to its final ~2000 bytes: what the
/// model was answering when it refused.
fn prompt_tail(prompt: &Prompt) -> String {
    const CAP: usize = 2000;
    let Some(last) = prompt.messages.last() else {
        return String::new();
    };
    let text = last.to_string();
    if text.len() <= CAP {
        return text;
    }
    let mut start = text.len() - CAP;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    format!("[…] {}", &text[start..])
}

/// One `inference_usage` event per response, at info: token counts and
/// cache hits for every agent on every transport. Until 0.35 only blallama's
/// own log carried these.
///
/// A [`Refusal`] is also an `inference_refusal` error carrying the trigger:
/// repeated refusals can get an API account banned, and the operator needs
/// to know what caused one.
///
/// [`Refusal`]: misanthropic::response::StopReason::Refusal
fn log_usage(
    agent_id: AgentId,
    response: &misanthropic::response::Message,
    prompt: &Prompt,
) {
    if matches!(
        response.stop_reason,
        Some(misanthropic::response::StopReason::Refusal)
    ) {
        let details = response.stop_details.as_deref();
        tracing::error!(
            event_type = "inference_refusal",
            agent_id = %agent_id,
            model = %response.model,
            response_id = %response.id,
            category = details.and_then(|d| d.category.as_deref()),
            explanation = details.and_then(|d| d.explanation.as_deref()),
            prompt_tail = %prompt_tail(prompt),
            "model refused"
        );
    }
    let usage = &response.usage;
    tracing::info!(
        event_type = "inference_usage",
        agent_id = %agent_id,
        model = %response.model,
        stop_reason = stop_reason_str(response),
        input_tokens = usage.input_tokens,
        cache_read_input_tokens = usage.cache_read_input_tokens.unwrap_or(0),
        cache_creation_input_tokens =
            usage.cache_creation_input_tokens.unwrap_or(0),
        output_tokens = usage.output_tokens,
        "inference usage"
    );
}

/// The wire name of the response's stop reason (`tool_use`, `end_turn`, …),
/// or `none`.
fn stop_reason_str(response: &misanthropic::response::Message) -> String {
    serde_json::to_value(response.stop_reason)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "none".to_owned())
}

/// One `session_stopping` per session the stopping run asks to close
fn log_stopping(agent_id: AgentId) {
    tracing::info!(
        event_type = "session_stopping",
        agent_id = %agent_id,
        "the run is stopping; the session closes after this turn"
    );
}

/// A `session_stalled` warning: the agent went [`MAX_STALLS`] rounds without
/// progress and is given up on. Silent until 2026-09-24, when mangled ids
/// stalled ~37% of a night's sessions unnoticed. `reason` is the agent's
/// [`stall_reason`](Agent::stall_reason), when it has one: a closing phase
/// that kept failing is not a tool-call stall.
fn log_stalled(
    agent_id: AgentId,
    model: &misanthropic::model::Model,
    stalls: usize,
    reason: Option<String>,
) {
    match reason {
        Some(reason) => tracing::warn!(
            event_type = "session_stalled",
            agent_id = %agent_id,
            model = %model,
            stalls,
            reason,
            "session abandoned: {reason}"
        ),
        None => tracing::warn!(
            event_type = "session_stalled",
            agent_id = %agent_id,
            model = %model,
            stalls,
            "session abandoned: no successful tool call in MAX_STALLS rounds"
        ),
    }
}
