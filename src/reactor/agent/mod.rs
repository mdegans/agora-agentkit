//! [`Agent`] and related traits like [`State`]

pub mod cache;
mod state;
pub use state::State;

#[cfg(feature = "seed")]
pub mod seed;

use std::num::NonZeroU32;

use misanthropic::{
    model::ModelInfo,
    prompt::{
        Prompt, TurnOrderError,
        message::{Block, Content, Role},
    },
    response::{self, Disposition, StopReason},
    tool::{Notification, Notifications, Tool, ToolBox, Use},
};

use super::inference;
use crate::ids::AgentId;

/// Box a concrete error into the boxed trait object the lifecycle hooks and
/// tool dispatch funnel through `Agent::Error: From<Box<dyn Error …>>`.
fn boxed<E: std::error::Error + Send + Sync + 'static>(
    e: E,
) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(e)
}

/// Seat `content` as the trailing user turn: a new message after an
/// assistant turn, or new blocks on the trailing user turn (turn order
/// forbids two adjacent), never a change to a block already there.
/// [`Prompt::seat`] does the placing, so a merge that would put a tool result
/// behind other content is refused rather than sent
pub fn seat_user(
    prompt: &mut Prompt,
    content: impl Into<Content>,
) -> Result<(), TurnOrderError> {
    prompt
        .seat((Role::User, content.into()), &mut None)
        .map(|_| ())
}

/// Seat a `reply` that can't be used (clipped, unparseable, a tool call
/// where none was wanted), so the retry *extends* the request that produced
/// it. Dropping the reply and adding the retry note to the message the
/// request ended with diverges inside that request instead, which costs the
/// tail on prefix caches anchored at message ends (blallama hybrid models).
///
/// Empty text blocks are left out (the API refuses them), a turn with nothing
/// visible gets [`THINKING_ONLY_PLACEHOLDER`], and each client `tool_use` is
/// answered with an error result saying `not_run`, in a new user turn. Follow
/// with [`seat_user`] for the note.
pub fn seat_unused_reply(
    prompt: &mut Prompt,
    reply: &response::Message,
    not_run: &str,
) -> Result<(), TurnOrderError> {
    let mut turn = reply.inner.clone();
    turn.content.retain(
        |block| !matches!(block, Block::Text { text, .. } if text.is_empty()),
    );
    // A reply clipped at `max_tokens` while still thinking ends in a thought
    // the model never closed. Seated as-is, the retry carries an open
    // thought, which templates can't render byte-exactly (blallama refuses
    // it: "message N carries an unclosed (open) thought", 2026-10-04,
    // Qwen 3.6). Drop it. Only this new tail changes; everything before it,
    // the cached prefix, is untouched. A thought followed by text or a call
    // was closed, and stays.
    if matches!(reply.stop_reason, Some(StopReason::MaxTokens))
        && matches!(
            turn.content.last(),
            Some(Block::Thought { .. } | Block::RedactedThought { .. })
        )
    {
        turn.content.pop();
    }
    let visible = turn.content.iter().any(|block| {
        !matches!(block, Block::Thought { .. } | Block::RedactedThought { .. })
    });
    if !visible {
        turn.content
            .push(Block::from(THINKING_ONLY_PLACEHOLDER.to_string()));
    }
    let results: Vec<Block> = turn
        .content
        .iter()
        .filter_map(|block| block.tool_use())
        .map(|call| {
            Block::from(
                misanthropic::tool::Result::new(call.id.clone(), not_run)
                    .error(),
            )
        })
        .collect();
    seat_assistant(prompt, turn)?;
    if !results.is_empty() {
        prompt.push_message((Role::User, results))?;
    }
    Ok(())
}

/// Seat an assistant `turn`. After a paused turn (seated so the next
/// request continues it) the reply continues it: merged into it where a
/// second assistant turn may not follow, appended where it may (after a
/// `server_tool_use`). One copy, for a resumed pause and for a reply after
/// one
pub fn seat_assistant(
    prompt: &mut Prompt,
    turn: impl Into<misanthropic::prompt::Message>,
) -> Result<(), TurnOrderError> {
    let turn: misanthropic::prompt::Message = turn.into();
    // Only the paused-partial case merges: an assistant turn after one
    // with no client tool call in it. Anything else (a tool call left
    // unanswered, say) is a real bug, and errs as `push_message` says
    let paused_partial = prompt.messages.last().is_some_and(|last| {
        last.role == Role::Assistant
            && turn.role == Role::Assistant
            && !last.content.iter().any(|b| b.tool_use().is_some())
            && matches!(
                last.may_precede(&turn),
                Err(TurnOrderError::BadTransition { .. })
            )
    });
    if paused_partial {
        prompt.seat(turn, &mut None)?;
    } else {
        prompt.push_message(turn)?;
    }
    Ok(())
}

/// Why a turn was not used, for [`Agent::on_unused`]. Nothing of such a turn
/// is seated and none of its tool calls run
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unused {
    /// `schema_enforcement_failed`: the output never matched a strict
    /// tool's schema or the output format's. The content can be empty or
    /// cut short
    SchemaEnforcementFailed,
    /// `model_context_window_exceeded`: cut off by the context window,
    /// which a higher `max_tokens` can't cure
    ContextWindow,
    /// A finished turn (`end_turn`, `stop_sequence`, `refusal`) that still
    /// carries a client tool call. A refusal or a stop sequence can cut a
    /// call short and leave valid JSON
    FinishedWithCalls,
    /// A finished turn that leaves a server tool call without a result: its
    /// own, or the paused turn's it continues. Only an assistant
    /// continuation may follow one
    ServerToolInFlight,
}

impl Unused {
    /// Why `response`, the reply to `prompt`, can't be used. `None` for a
    /// turn that can, and for a pause or a `max_tokens` clip, which have
    /// their own hooks
    pub fn of(prompt: &Prompt, response: &response::Message) -> Option<Self> {
        match response.disposition() {
            Disposition::Discard => Some(Self::SchemaEnforcementFailed),
            Disposition::Clipped => matches!(
                response.stop_reason,
                Some(StopReason::ModelContextWindowExceeded)
            )
            .then_some(Self::ContextWindow),
            Disposition::Done => {
                let content = &response.inner.content;
                if content.iter().any(|block| block.tool_use().is_some()) {
                    return Some(Self::FinishedWithCalls);
                }
                // With the paused partial it continues, as seated
                let blocks: Vec<Block> = prompt
                    .messages
                    .iter()
                    .rev()
                    .take_while(|m| m.role == Role::Assistant)
                    .flat_map(|m| m.content.iter())
                    .chain(content.iter())
                    .cloned()
                    .collect();
                let turn = misanthropic::prompt::Message::from((
                    Role::Assistant,
                    Content(blocks),
                ));
                turn.unfinished_server_tool_uses()
                    .next()
                    .is_some()
                    .then_some(Self::ServerToolInFlight)
            }
            Disposition::Paused | Disposition::ToolUse => None,
        }
    }

    /// What the model is told happened to `response`: that the attempt was
    /// not used, and why. Worded, as [`TRUNCATION_WARNING`] is, so that only
    /// the attempt reads as dropped, not anything posted before it
    ///
    /// [`TRUNCATION_WARNING`]: super::ask::TRUNCATION_WARNING
    pub fn what(self, response: &response::Message) -> String {
        let stop = super::stop_reason_str(response);
        // Said only of a turn that carried a call of the agent's own, and
        // none the server ran itself: that one may have run
        let content = &response.inner.content;
        let kept = if content.iter().any(|b| b.tool_use().is_some())
            && !content
                .iter()
                .any(|b| matches!(b, Block::ServerToolUse { .. }))
        {
            "No tool call in it was run, and nothing in it was kept."
        } else {
            "Nothing in it was kept."
        };
        match self {
            Self::SchemaEnforcementFailed => format!(
                "Your previous attempt at this turn was not used: the \
                 server reported that its output did not match the schema \
                 of a tool or of the output format (stop reason `{stop}`), \
                 so it was discarded whole. {kept}"
            ),
            Self::ContextWindow => format!(
                "Your previous attempt at this turn was not used: it was \
                 cut off because the model's context window is full (stop \
                 reason `{stop}`). {kept}"
            ),
            Self::FinishedWithCalls => format!(
                "Your previous attempt at this turn was not used: it \
                 carried a tool call but ended with stop reason `{stop}`, \
                 not `tool_use`, and a tool call in such a turn can be cut \
                 short. {kept}"
            ),
            Self::ServerToolInFlight => format!(
                "Your previous attempt at this turn was not used: it ended \
                 (stop reason `{stop}`) while a server tool call in it had \
                 no result. Nothing in it was kept."
            ),
        }
    }

    /// [`what`](Self::what), then what to do about it
    pub fn note(self, response: &response::Message) -> String {
        let next = match self {
            Self::SchemaEnforcementFailed => {
                "Respond again, keeping to the schemas."
            }
            Self::ContextWindow => {
                "Respond again, much more briefly: there is little room left."
            }
            Self::FinishedWithCalls => {
                "Respond again. If you meant to call a tool, call it again."
            }
            Self::ServerToolInFlight => "Respond again.",
        };
        format!("{} {next}", self.what(response))
    }
}

/// Seat `note` where the turn it is about would have been: on the trailing
/// user turn, after taking back any paused partial turn the unused reply
/// continued (every trailing assistant message; a user turn can't follow an
/// unanswered `server_tool_use`). Only the tail after the last user turn is
/// cut
pub fn seat_unused_note(
    prompt: &mut Prompt,
    note: impl Into<Content>,
) -> Result<(), TurnOrderError> {
    while prompt
        .messages
        .last()
        .is_some_and(|m| m.role == Role::Assistant)
    {
        prompt.messages.pop();
    }
    seat_user(prompt, note)
}

/// Seat drained `notes` as [`Role::User`] content via [`seat_user`]: one
/// label per source, naming its authoritative source, before everything
/// that source sent, in the order the sources first sent (agora
/// `docs/design-runner-events.md` §3.3)
// TODO: honor `Notification::preferred_roles` (via `Prompt::resolve_role`)
// once a tool actually prefers something other than `User`.
fn seat_notifications(
    prompt: &mut Prompt,
    notes: Vec<Notification>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut sources: Vec<(std::sync::Arc<str>, Vec<Block>)> = Vec::new();
    for note in notes {
        match sources
            .iter_mut()
            .find(|(source, _)| *source == note.source)
        {
            Some((_, blocks)) => blocks.extend(note.content.0),
            None => sources.push((note.source, note.content.0)),
        }
    }
    let mut blocks: Vec<Block> = Vec::new();
    for (source, mut content) in sources {
        blocks.push(format!("[notification: {source}]").into());
        blocks.append(&mut content);
    }
    seat_user(prompt, blocks).map_err(boxed)
}

/// The text seated after a thinking-only quiescent turn's thought, so the
/// turn renders as closed on every template. Visible to the model on its
/// next turn; worded as what happened, not as something it said.
pub const THINKING_ONLY_PLACEHOLDER: &str = "(no reply)";

/// The default [`Agent::handle`] body as a free function: pass through a
/// `PauseTurn`; route a `MaxTokens` clip to [`Agent::on_truncate`] and any
/// other turn that can't be used ([`Unused`]) to [`Agent::on_unused`];
/// dispatch the `tool_use` blocks of a [`Disposition::ToolUse`] turn, and of
/// no other, through the [`ToolBox`] (seating the `tool_result`-led user
/// turn); hand a quiescent response to [`Agent::on_quiesce`] — unless a tool
/// pushed [`Notification`]s meanwhile, which are seated instead. Free so a
/// `handle` override (e.g. a phase machine) can delegate its tool-using
/// phase back to it.
pub async fn default_handle<A: Agent>(
    agent: &mut A,
    response: response::Message,
) -> Result<Control, A::Error> {
    // A paused turn is waiting on an in-flight server tool — resuming it is
    // `on_pause`'s job, and seating the partial turn is what makes the
    // difference between resuming and re-running the tool.
    if matches!(response.stop_reason, Some(StopReason::PauseTurn)) {
        return agent.on_pause(response).await;
    }

    // Nothing from a clipped turn is seated or dispatched — a truncated
    // `tool_use` can arrive as valid JSON yet be missing arguments the
    // model never got to emit.
    if matches!(response.stop_reason, Some(StopReason::MaxTokens)) {
        return agent.on_truncate(&response).await;
    }

    // Nor from any other turn that can't be used: discarded for its schema,
    // cut by the context window, or finished while still carrying a call
    if let Some(why) = Unused::of(agent.prompt(), &response) {
        // Categories and counts only, never the turn's words
        tracing::warn!(
            event_type = "turn_unused",
            agent_id = %agent.id(),
            model = %response.model,
            response_id = %response.id,
            stop_reason = super::stop_reason_str(&response),
            why = ?why,
            tool_calls = response
                .inner
                .content
                .iter()
                .filter(|block| block.tool_use().is_some())
                .count(),
            output_tokens = response.usage.output_tokens,
            "a turn was not used: nothing of it is seated and no tool ran"
        );
        return agent.on_unused(&response, why).await;
    }

    // Tools run only from a turn that ended to use them (or one with no
    // stop reason that carries calls, for providers that report none). A
    // clip this release has no name for dispatches nothing: `on_truncate`
    // bounds it as it does `max_tokens`
    let calls: Vec<Use> = match response.disposition() {
        Disposition::ToolUse => response
            .inner
            .content
            .iter()
            .filter_map(|block| block.tool_use().cloned())
            .collect(),
        Disposition::Clipped => return agent.on_truncate(&response).await,
        Disposition::Paused | Disposition::Discard | Disposition::Done => {
            Vec::new()
        }
    };

    if calls.is_empty() {
        // Quiescent: seat the assistant turn, then advance the session —
        // unless a tool pushed content meanwhile, in which case seat that
        // and keep going so the model can react to it.
        //
        // A turn that is *only* thinking (no text, no tool call) is seated
        // with a short placeholder text after the thought. Not seating it
        // (the earlier behaviour) put the next instruction *inside* the
        // previous user message, which grows a message the prefix cache
        // already holds and costs the tail on caches anchored at message
        // ends (coax on Mistral, ~5.5k, 2026-10-02). Seated, the previous
        // prompt and the thought stay a prefix. The placeholder is needed
        // because some chat templates (Mistral Small 4) render a thought
        // with no answer after it as an open thought — a client error on
        // resubmission (observed 2026-09-12 on blallama).
        let visible = response.inner.content.iter().any(|block| {
            !matches!(
                block,
                Block::Thought { .. } | Block::RedactedThought { .. }
            )
        });
        let mut turn = response.inner.clone();
        if !visible {
            tracing::debug!(
                "thinking-only quiescent turn seated with a placeholder"
            );
            turn.content
                .push(Block::from(THINKING_ONLY_PLACEHOLDER.to_string()));
        }
        {
            let (_, prompt) = agent.parts();
            seat_assistant(prompt, turn)
                .map_err(|e| A::Error::from(boxed(e)))?;
        }
        let notes = agent.drain_notifications();
        if !notes.is_empty() {
            let (_, prompt) = agent.parts();
            seat_notifications(prompt, notes).map_err(A::Error::from)?;
            return Ok(Control::Continue);
        }
        return agent.on_quiesce(&response).await;
    }

    // Dispatch the tool calls; seat all results as one user turn.
    let (tools, prompt) = agent.parts();
    seat_assistant(prompt, response.inner)
        .map_err(|e| A::Error::from(boxed(e)))?;
    let mut results = Vec::with_capacity(calls.len());
    let mut progressed = false;
    for call in calls {
        let result = tools.call(call).await;
        progressed |= !result.is_error;
        results.push(Block::from(result));
    }
    prompt
        .push_message((Role::User, results))
        .map_err(|e| A::Error::from(boxed(e)))?;

    Ok(if progressed {
        Control::Continue
    } else {
        Control::Stalled
    })
}

/// An `Agent` abstraction.
#[async_trait::async_trait]
pub trait Agent: Sized + Send {
    /// Serializable [`Agent`] `State`. Should include everything necessary to
    /// save/load the agent in the same functional state.
    type State: State;
    /// Ephemeral per-process context cloned into every [`new`](Agent::new) —
    /// shared clients, secret handles: anything that must never ride `State`'s
    /// serialization plane. `()` when none is needed
    type Context: Clone + Send;
    type Error: super::Error + From<Box<dyn std::error::Error + Send + Sync>>;

    /// Reconstruct from persisted state plus per-process `context`. Sync and
    /// fallible: build the base prompt and the [`ToolBox`]; defer *all* async
    /// setup to [`on_init`](Agent::on_init).
    fn new(
        id: AgentId,
        state: Self::State,
        context: Self::Context,
    ) -> Result<Self, Self::Error>;

    /// Unique UUID for this [`Agent`]
    fn id(&self) -> AgentId;

    /// [`Agent::State`] accessor for snapshotting.
    // Sync by design: content pushed from subscribed tools drains at the turn
    // boundary (`on_turn`), never mid-accessor.
    fn state(&self) -> &Self::State;

    /// The request to send next. **Invariant: the returned prompt always ends
    /// in a [`Role::User`](misanthropic::prompt::message::Role) message** — the
    /// default [`handle`](Agent::handle)'s tool path re-establishes it; an
    /// [`on_quiesce`](Agent::on_quiesce) override returning
    /// [`Control::Continue`] must do the same.
    fn prompt(&self) -> &Prompt;

    /// The toolbox and working prompt, borrowed together so the default
    /// `handle` and the lifecycle hooks can wire them without a double `&mut
    /// self`.
    fn parts(&mut self) -> (&mut ToolBox, &mut Prompt);

    /// The aggregate [`Notifications`] receiver, when the agent holds one
    /// (take it once via [`ToolBox::subscribe`] in an
    /// [`on_init`](Agent::on_init) override). The provided defaults drain it
    /// at every turn boundary — [`on_turn`](Agent::on_turn) merges pushes into
    /// the outgoing user turn, and a quiescent [`handle`](Agent::handle) with
    /// pending pushes seats them and continues instead of quiescing — so a
    /// tool that pushes (a finished background job, an incoming message)
    /// re-engages the model with no polling. `None` (the default) disables
    /// draining.
    fn notifications(&mut self) -> Option<&mut Notifications> {
        None
    }

    /// Every queued [`Notification`], without blocking. See
    /// [`notifications`](Agent::notifications).
    fn drain_notifications(&mut self) -> Vec<Notification> {
        let mut notes = Vec::new();
        if let Some(rx) = self.notifications() {
            while let Ok(note) = rx.try_recv() {
                notes.push(note);
            }
        }
        notes
    }

    /// Consume one assistant response and tell the reactor what to do next.
    ///
    /// The **default** is the whole agentic mechanic and rarely needs
    /// overriding: pass through a `PauseTurn`; route a `MaxTokens` clip to
    /// [`on_truncate`](Agent::on_truncate) and any other turn that can't be
    /// used to [`on_unused`](Agent::on_unused); otherwise, for a turn that
    /// ended to use tools, dispatch its `tool_use` blocks through the
    /// [`ToolBox`] (seating the `tool_result`-led user turn) or — if the
    /// model called no tools — hand the quiescent response to
    /// [`on_quiesce`](Agent::on_quiesce). A round
    /// that lands no successful tool call returns [`Control::Stalled`], which
    /// the reactor counts toward a give-up cap.
    ///
    /// Override only for agents whose step isn't "use tools until quiescent" —
    /// and delegate the tool-using part back to [`default_handle`] (traits
    /// have no `super::handle`).
    async fn handle(
        &mut self,
        response: response::Message,
    ) -> Result<Control, Self::Error> {
        default_handle(self, response).await
    }

    /// Decide what happens when the model stops calling tools.
    // We might not need this. It's a common theme downstream to have an
    // interview after the session (update memory, survey, potential chat),
    // however that can be implemented in a `handle` override.
    async fn on_quiesce(
        &mut self,
        response: &response::Message,
    ) -> Result<Control, Self::Error> {
        let _ = response;
        Ok(Control::Done(Outcome::Complete))
    }

    /// Decide what happens when a turn pauses mid-flight
    /// ([`StopReason::PauseTurn`]): a server tool the API runs itself — web
    /// search, web fetch — is still working, and the assistant turn came back
    /// partial, carrying the `server_tool_use` block.
    ///
    /// **The default seats that partial turn and continues**, which is what
    /// resumes the tool rather than restarting it. Dropping it instead re-sends
    /// a byte-identical prompt, so the model runs — and you pay for — the same
    /// search again, and nothing bounds the repeat: the reactor's stall cap
    /// counts [`Stalled`](Control::Stalled), and a pause reports progress.
    ///
    /// Override to bound the number of resumptions per session (the seed agent
    /// does) or to abandon a paused turn on a deadline.
    async fn on_pause(
        &mut self,
        response: response::Message,
    ) -> Result<Control, Self::Error> {
        let (_, prompt) = self.parts();
        seat_assistant(prompt, response.inner)
            .map_err(|e| Self::Error::from(boxed(e)))?;
        Ok(Control::Continue)
    }

    /// Decide what happens when the response was clipped by
    /// [`max_tokens`](Prompt::max_tokens). The default makes the retry
    /// meaningful rather than blind: double the budget — clamped to the
    /// [`model`](Agent::model) ceiling, when the agent declares one — and
    /// return [`Control::Stalled`] so the stall cap still bounds attempts.
    /// Override to e.g. seat a nudge instead.
    async fn on_truncate(
        &mut self,
        response: &response::Message,
    ) -> Result<Control, Self::Error> {
        let _ = response;
        // 0 = no declared ceiling (`ModelInfo::max_tokens` is
        // serde-defaulted): double unclamped; the stall cap bounds the growth.
        let ceiling = self.model().max_tokens;
        let (_, prompt) = self.parts();
        let current = prompt.max_tokens.get();
        let mut raised = current.saturating_mul(2);
        if ceiling != 0 {
            raised = raised.min(ceiling);
        }
        // At (or past) the ceiling nothing is left to raise and this
        // degenerates to a plain stall.
        if let Some(raised) =
            NonZeroU32::new(raised).filter(|r| r.get() > current)
        {
            prompt.max_tokens = raised;
        }
        Ok(Control::Stalled)
    }

    /// Decide what happens when a turn can't be used, for a reason other
    /// than a pause or a `max_tokens` clip: see [`Unused`]. Nothing of it
    /// has been seated and none of its tool calls has run, and an override
    /// must keep it so: a seated turn with an unanswered `tool_use` makes
    /// every later request a 400.
    ///
    /// The default takes back any paused partial turn the reply continued,
    /// tells the model on the trailing user turn ([`Unused::note`], through
    /// [`seat_unused_note`]) and returns [`Control::Stalled`], so the stall
    /// cap bounds the retries as it does a clip's. A `refusal` that carries
    /// a call is retried like the rest: override to end the session on one.
    async fn on_unused(
        &mut self,
        response: &response::Message,
        why: Unused,
    ) -> Result<Control, Self::Error> {
        let note = why.note(response);
        let (_, prompt) = self.parts();
        seat_unused_note(prompt, note)
            .map_err(|e| Self::Error::from(boxed(e)))?;
        Ok(Control::Stalled)
    }

    /// A minimal prompt whose prefix (tools + system + their pinned cache
    /// breakpoints) matches what every turn of this agent sends. The
    /// round-major path uses it to write the shared cache entry once per
    /// model before the first batch, so round 1 *reads* the prefix instead
    /// of writing it N times. The default is that prefix — tools + system
    /// with a one-token ping — since it's what nearly every agent shares;
    /// `None` (also the default when no system is seated yet) disables
    /// priming. Only meaningful after [`on_init`](Agent::on_init).
    fn prime_prompt(&self) -> Option<Prompt> {
        let p = self.prompt();
        let system = p.system.as_ref()?;
        if !system.has_cache() {
            // Nothing can ever read what the ping would write — this
            // almost always means the prompt assembly forgot the
            // breakpoint, so say so rather than silently skipping.
            tracing::warn!("system has no cache breakpoint; skipping prime");
            return None;
        }
        // Clone the prompt wholesale and clear only the messages: any
        // field that diverges from the real turns (`tool_choice`
        // especially) keys a different cache entry on Anthropic, and a
        // prime nothing reads is worse than none.
        let mut prime = p.clone();
        prime.messages.clear();
        prime.max_tokens = NonZeroU32::new(1).expect("nonzero");
        prime.push_message((Role::User, "ping")).ok()?;
        Some(prime)
    }

    /// Install tool definitions and run each tool's `on_init`. Called once by
    /// the reactor right after construction.
    async fn on_init(&mut self) -> Result<(), Self::Error> {
        let (tools, prompt) = self.parts();
        tools.prepare(prompt).await?;
        Ok(())
    }

    /// Refresh per-turn tool context, merge any pushed [`Notification`]s
    /// into the outgoing user turn, then [`roll_breakpoints`] per the
    /// admitted [`quirks`](Agent::quirks). Called before each `infer` — an
    /// override that still wants cached tails must keep the roll last.
    ///
    /// [`roll_breakpoints`]: cache::roll_breakpoints
    async fn on_turn(&mut self) -> Result<(), Self::Error> {
        {
            let (tools, prompt) = self.parts();
            tools.on_turn(prompt).await?;
        }
        let notes = self.drain_notifications();
        if !notes.is_empty() {
            let (_, prompt) = self.parts();
            seat_notifications(prompt, notes).map_err(Self::Error::from)?;
        }
        let quirks = self.quirks().unwrap_or_default();
        let (_, prompt) = self.parts();
        cache::roll_breakpoints(&quirks, prompt);
        Ok(())
    }

    /// Tear down tools. Called once before the final save.
    async fn on_teardown(&mut self) -> Result<(), Self::Error> {
        let (tools, prompt) = self.parts();
        tools.on_teardown(prompt).await?;
        Ok(())
    }

    /// The session completed ([`Outcome::Complete`]) and the reactor has
    /// committed [`state`](Agent::state) to [`Storage`](super::Storage).
    /// Called at most once per session, after
    /// [`on_teardown`](Agent::on_teardown) and the save; never for a session
    /// that failed, stalled or errored, or whose save didn't commit. For
    /// clean-up that must wait until the session's state is safe on disk,
    /// like a journal of the session's writes kept against its loss
    /// (`reactor::journal`, with `fs-storage`). An error is logged and changes
    /// nothing: the session stays complete and saved. The default does
    /// nothing.
    async fn on_saved(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    /// The run is stopping after the current turn
    /// ([`StopLevel::EndTurn`](crate::reactor::StopLevel::EndTurn)): close
    /// the session as soon as it can close well. Called at every turn
    /// boundary once the run is stopping, after the session's first turn
    /// (so a session never closes having done nothing), after a
    /// [`handle`](Agent::handle) that didn't end the session and before the
    /// next [`on_turn`](Agent::on_turn); so it must be idempotent, and a
    /// phase that can't close yet may return [`Control::Continue`] and close
    /// at a later boundary. What it returns is taken as `handle`'s would be:
    /// [`Control::Continue`] sends the prompt as it now stands (the closing
    /// turn the agent seated, say), [`Control::Done`] ends the session. The
    /// closing turns are the agent's to bound.
    ///
    /// The default ends the session now as [`Outcome::Failed`]: the reactor
    /// tears it down and saves what it has, without calling it complete. The
    /// seed agent closes the way a spent round budget does.
    async fn on_stop(&mut self) -> Result<Control, Self::Error> {
        Ok(Control::Done(Outcome::Failed))
    }

    /// Whether the request about to be sent may be abandoned if the run
    /// starts ending its turns while it is in flight: an optional question
    /// after the session's essential work is taken (the seed agent's after
    /// its closing memory rewrite), so the session saves at once rather
    /// than wait on a slow reply (0.193.1). The reactor then stops waiting
    /// for the reply and calls [`abandon_on_stop`](Agent::abandon_on_stop).
    /// The default: never
    fn abandonable_on_stop(&self) -> bool {
        false
    }

    /// The request [`abandonable_on_stop`](Agent::abandonable_on_stop) said
    /// could be abandoned was, its reply never taken: drop the question,
    /// recording nothing of it, and say how the session goes on (as
    /// [`on_stop`](Agent::on_stop)). The default ends it as failed
    async fn abandon_on_stop(&mut self) -> Result<Control, Self::Error> {
        Ok(Control::Done(Outcome::Failed))
    }

    /// The session's state was saved (`saved`) or not, after its teardown,
    /// however it ended: called once for every agent whose session ran, on
    /// both paths, as soon as the save is settled and before
    /// [`on_saved`](Agent::on_saved) when that runs. For
    /// bookkeeping that must end with the session whatever its outcome (a
    /// runner's record of sessions in flight, 0.193.1). An error is logged.
    /// The default does nothing
    async fn on_settled(&mut self, saved: bool) -> Result<(), Self::Error> {
        let _ = saved;
        Ok(())
    }

    /// The model and [`Capabilities`] this agent requires. The reactor negotiates
    /// it against what the endpoint offers ([`Inference::models`]) to route the
    /// agent to the batch or sequential path, or reject it.
    ///
    /// [`Capabilities`]: misanthropic::model::Capabilities
    /// [`Inference::models`]: super::Inference::models
    fn model(&self) -> ModelInfo;

    /// Complete the admission handshake: receive the *negotiated* offered
    /// `model` and the endpoint's [`Quirks`] after negotiation, before any
    /// inference. Sync by design — configure the [`Prompt`], stash what
    /// [`quirks`](Agent::quirks) should return. The default keeps nothing.
    ///
    /// [`Quirks`]: inference::Quirks
    fn on_admit(&mut self, model: &ModelInfo, quirks: &inference::Quirks) {
        let _ = (model, quirks);
    }

    /// The endpoint [`Quirks`] this agent was admitted with, if it kept them
    /// (see [`on_admit`](Agent::on_admit)). Provided defaults consume this
    /// via `unwrap_or_default`.
    ///
    /// [`Quirks`]: inference::Quirks
    fn quirks(&self) -> Option<inference::Quirks> {
        None
    }

    /// Why the session stalled out, when the agent knows better than "no
    /// successful tool call" — a closing phase whose output kept failing to
    /// parse, say. The reactor logs it on the stall and in
    /// `session_finished`.
    fn stall_reason(&self) -> Option<String> {
        None
    }
}

/// An [`Agent`] whose session ends in a closing exchange (the seed agent's
/// survey) that an agent wrapping it can hold back, to ask its own questions
/// first and still leave that exchange last
///
/// Held, the session returns [`Control::Done`] where the epilogue would
/// begin; the wrapper asks what it wants on the same transcript, then calls
/// [`begin_epilogue`](Epilogue::begin_epilogue) and hands the responses back
/// to [`Agent::handle`] until the next `Done`.
#[async_trait::async_trait]
pub trait Epilogue: Agent {
    /// Hold the epilogue for [`begin_epilogue`](Epilogue::begin_epilogue).
    /// Call before the first [`Agent::handle`]
    fn hold_epilogue(&mut self);

    /// Begin the held epilogue: [`Control::Continue`] with its turn seated,
    /// or [`Control::Done`] when there is none this session (or no room
    /// for it). Async since 0.157: the epilogue is a question, seated by
    /// the [`ask`](super::ask) driver
    async fn begin_epilogue(&mut self) -> Result<Control, Self::Error>;
}

/// What the reactor should do after [`Agent::handle`] / [`Agent::on_quiesce`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Progress was made (tool results seated, or a new turn began). Keep going.
    Continue,
    /// A round happened but landed nothing: no successful tool call, couldn't
    /// be parsed, or the response was clipped or not used ([`Unused`]). The
    /// reactor counts consecutive stalls and gives up past a cap.
    Stalled,
    /// The session is over.
    Done(Outcome),
}

/// Why a session ended as failed ([`Outcome::Failed`]), for the agent to be
/// told at its next session start (Steward, 2026-11-06), and for an
/// operator's alert. Categories, a question's name and a round only: never
/// what was said. Persisted in a session journal's `ended` line
/// (`reactor::journal`), so it reads back as written.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionFailure {
    /// The API refused a reply (`stop_reason: refusal`), which ends any
    /// session (Steward, 2026-11-06)
    Refused {
        /// `"acting"`, or the question's name (`"memory"`, `"survey"`)
        during: String,
        /// The acting round (1-based), when acting
        #[serde(default, skip_serializing_if = "Option::is_none")]
        round: Option<usize>,
        /// The model that refused
        model: String,
        /// The refused response's id
        response_id: String,
    },
    /// The reactor's stall cap: acting, or the memory rewrite, got nothing
    /// usable in a row
    Stalled { during: String },
    /// No room left in the context for the memory rewrite
    NoRoom { during: String },
    /// Inference or another error, as far as the agent can tell
    Error,
    /// The runner was stopping and its stop's bound passed, so it exited
    /// with the session still in flight (written to the journal by the
    /// runner as it exits, 0.193.1). `during`: `"acting"`, or the
    /// question's name (`"memory"`)
    Cut { during: String },
}

/// How a finished agent's session resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The session ran to a clean end (quiescence + interview).
    Complete,
    /// The session gave up — stall cap hit or an unrecoverable error. The agent
    /// is still persisted, but flagged as failed.
    Failed,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(content: Vec<Block>, stop: StopReason) -> response::Message {
        response::Message::builder("claude-haiku-4-5", Content(content).into())
            .stop_reason(stop)
            .build()
    }

    fn thought(text: &str) -> Block {
        Block::Thought {
            thought: text.to_string().into(),
            signature: "sig".into(),
        }
    }

    /// The assistant turn `seat_unused_reply` seats after a user prompt
    fn seated(reply: &response::Message) -> serde_json::Value {
        let mut prompt = Prompt::default();
        prompt.push_message((Role::User, "act")).expect("user turn");
        seat_unused_reply(&mut prompt, reply, "not run").expect("seats");
        serde_json::to_value(&prompt.messages[1]).unwrap()
    }

    fn types(turn: &serde_json::Value) -> Vec<String> {
        turn["content"]
            .as_array()
            .expect("block array")
            .iter()
            .map(|b| b["type"].as_str().unwrap().to_string())
            .collect()
    }

    /// A reply clipped inside its thought is seated without that open thought
    #[test]
    fn a_clipped_open_thought_is_dropped() {
        let turn =
            seated(&reply(vec![thought("still going")], StopReason::MaxTokens));
        assert_eq!(types(&turn), ["text"], "{turn}");
        assert_eq!(turn["content"][0]["text"], THINKING_ONLY_PLACEHOLDER);
    }

    /// A thought followed by text was closed before the clip, and stays
    #[test]
    fn a_clipped_reply_keeps_a_closed_thought() {
        let turn = seated(&reply(
            vec![thought("done"), Block::from("partial answ".to_string())],
            StopReason::MaxTokens,
        ));
        assert_eq!(types(&turn), ["thinking", "text"], "{turn}");
        assert_eq!(turn["content"][1]["text"], "partial answ");
    }

    fn note(source: &str, text: &str) -> Notification {
        Notification {
            source: source.into(),
            content: text.to_string().into(),
            preferred_roles: vec![Role::User],
        }
    }

    fn texts(turn: &serde_json::Value) -> Vec<String> {
        turn["content"]
            .as_array()
            .expect("block array")
            .iter()
            .map(|b| match b["type"].as_str().unwrap() {
                "text" => b["text"].as_str().unwrap().to_string(),
                other => format!("<{other}>"),
            })
            .collect()
    }

    /// A tool's pushes are seated after the tool results they arrive
    /// behind, merged into that turn with the results still leading, and
    /// labelled once per source however many each sent (design §3.3)
    #[test]
    fn pushes_follow_tool_results_labelled_once_per_source() {
        let mut prompt = Prompt::default();
        prompt.push_message((Role::User, "act")).unwrap();
        let turn: misanthropic::prompt::Message =
            serde_json::from_value(serde_json::json!({
                "role": "assistant",
                "content": [{"type": "tool_use", "id": "toolu_1",
                             "name": "agora", "input": {}}]
            }))
            .unwrap();
        prompt.push_message(turn).unwrap();
        let results: misanthropic::prompt::Message =
            serde_json::from_value(serde_json::json!({
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": "toolu_1",
                             "content": "done"}]
            }))
            .unwrap();
        prompt.push_message(results).unwrap();

        seat_notifications(
            &mut prompt,
            vec![
                note("agora_events", "New direct message 1a2b3c4d from alice."),
                note("other", "something else"),
                note("agora_events", "New broadcast 5e6f7a8b from bob."),
            ],
        )
        .unwrap();

        assert_eq!(prompt.messages.len(), 3, "merged, not a new turn");
        let tail =
            serde_json::to_value(prompt.messages.last().unwrap()).unwrap();
        assert_eq!(
            texts(&tail),
            [
                "<tool_result>",
                "[notification: agora_events]",
                "New direct message 1a2b3c4d from alice.",
                "New broadcast 5e6f7a8b from bob.",
                "[notification: other]",
                "something else",
            ],
            "{tail}"
        );
    }

    /// `seat_assistant` merges only a paused partial: after an assistant
    /// turn holding a client tool call nobody answered, a second assistant
    /// turn still errs, as it always did
    #[test]
    fn seat_assistant_merges_only_a_paused_partial() {
        let mut prompt = Prompt::default();
        prompt.push_message((Role::User, "act")).unwrap();
        seat_assistant(&mut prompt, (Role::Assistant, "Let me")).unwrap();
        seat_assistant(&mut prompt, (Role::Assistant, " look.")).unwrap();
        assert_eq!(prompt.messages.len(), 2, "merged");

        let mut prompt = Prompt::default();
        prompt.push_message((Role::User, "act")).unwrap();
        let call: misanthropic::prompt::Message =
            serde_json::from_value(serde_json::json!({
                "role": "assistant",
                "content": [{"type": "tool_use", "id": "toolu_1",
                             "name": "agora", "input": {}}]
            }))
            .unwrap();
        prompt.push_message(call).unwrap();
        assert!(
            seat_assistant(&mut prompt, (Role::Assistant, "more")).is_err(),
            "an unanswered tool_use is a bug, not a pause"
        );
        assert_eq!(prompt.messages.len(), 2);
    }

    /// An unclipped thinking-only reply keeps its thought, closed by the
    /// placeholder
    #[test]
    fn an_unclipped_thought_is_kept() {
        let turn = seated(&reply(vec![thought("done")], StopReason::EndTurn));
        assert_eq!(types(&turn), ["thinking", "text"], "{turn}");
        assert_eq!(turn["content"][1]["text"], THINKING_ONLY_PLACEHOLDER);
    }
}
