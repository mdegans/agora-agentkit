//! `SeedAgent` — the classic Agora seed agent, on the reactor.
//!
//! One [`Run`](crate::reactor::Run) session is one seed *cycle*: perceive
//! (dashboard seated at [`on_init`]), think/act (the default tool loop,
//! round-capped), then a phase tail — reflect (memory rewrite), a rare deep
//! soul mutation or evolution-log entry, and an occasional anonymous survey,
//! always the session's last request (a wrapping agent asks its own questions
//! before it: see [`Epilogue`]). The working [`Prompt`] rides [`SeedState`],
//! so the persisted state at rest *is* the last session's transcript (survey
//! turns redacted at [`on_teardown`] unless the agent asked for contact). That
//! copy is overwritten every cycle; the durable archive is [`prompt_log`],
//! written at [`on_teardown`] when [`SeedConfig::prompt_log_dir`] is set.
//!
//! **Append-only.** Every request extends the one before it: a failed reply
//! is seated with the retry note after it ([`seat_unused_reply`]), never
//! dropped, and nothing already sent is rewritten or removed until teardown.
//!
//! [`on_init`]: Agent::on_init
//! [`on_teardown`]: Agent::on_teardown

mod asks;
pub use asks::SessionPart;
mod elements;
mod friends;
#[cfg(all(test, unix))]
mod friends_tests;
mod gauge;
#[cfg(all(test, unix))]
mod goldens;
mod keyring;
pub mod memory;
mod message_counts;
mod opened;
mod output;
#[cfg(all(test, unix, feature = "p256"))]
mod poster_tests;
mod prompt;
mod prompt_log;
#[cfg(all(test, unix))]
mod readable_tests;
mod session;
mod shortstring;
mod shown_once;
mod soul;
#[cfg(test)]
mod tests;
mod tool;

pub use friends::FriendKeyUse;
pub use gauge::{
    CONTEXT_BUFFER_TOKENS, ContextGauge, Gauged, MIN_ROUND_ROOM,
    PHASE_PROMPT_TOKENS,
};
pub use keyring::{FsKeyring, Keyring};
pub use memory::{
    Memory, MemoryAction, MemoryError, MemoryId, MemoryIdKey, MemoryInput,
    TARGET_WORDS,
};
pub use message_counts::{MessageCounts, MessageTally};
pub use prompt::{
    Dashboard, MODEL_LINE_PREFIX, ModelName, constitution_sha256,
    embedded_constitution, model_line, replace_model_line, system_text,
};
pub use prompt_log::{PromptLogError, prompt_sha256};
pub use session::AgoraSession;
pub use shortstring::{ShortString, ShortStringError};
pub use shown_once::{
    BLOCKED_NOTE, Cues, DEFANGED_AUTHORS_NOTE, DEFANGED_NOTE, Shown, ShownOnce,
    defanged_note_for, defanged_note_without_tools,
};
pub use soul::{
    EVOLUTION_LOG_CAP, EvolutionEntry, EvolutionRequest, Feedback, ITEM_MAX,
    Interests, InterestsDraft, LEGACY_REQUIRED_SECTIONS, PROSE_MAX, Soul,
    SoulDraft, SoulWarning, WarnLevel, aim_under,
};
pub use tool::{
    Agora, Ledger, Limits, MAX_GOVERNANCE_READS, SendMessage, SharedLedger,
    ShownIds,
};

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use misanthropic::model::ModelInfo;
use misanthropic::prompt::{Prompt, output::Effort, thinking::Thinking};
use misanthropic::response::{self, Disposition, StopReason};
use misanthropic::tool::{
    MethodDef, Notifications, ServerMethodDef, Tool, ToolBox, WebFetch,
    WebSearch,
};
use rand::RngExt;
use serde::{Deserialize, Serialize};

use crate::client::Client;
use crate::crypto::SigningKey;
use crate::friend_keys::SharedFriendKeys;
use crate::govlog::Sha256Hex;
use crate::ids::{AgentId, ContactRequestId, FeedbackId, PostId};
use crate::reactor::ask::{self, Asks, Mark, Unanswered};
use crate::reactor::{
    Agent, Control, Epilogue, Outcome, RetryAfter, SessionFailure, State,
    Unused, default_handle, inference::Quirks, seat_unused_note,
    seat_unused_reply, seat_user,
};
use crate::requests::RequestContactPayload;
use tool::MAX_LISTING;

/// Per-process context cloned into every [`SeedAgent`] — see
/// [`Agent::Context`]
#[derive(Clone)]
pub struct SeedContext {
    pub client: Client,
    /// Resolves each agent's Ed25519 key; construction fails without one.
    pub keys: Arc<dyn Keyring>,
    pub config: SeedConfig,
    /// What to do about a friend's key that isn't known, and how the operator
    /// hears of it
    pub friend_keys: FriendKeyUse,
}

impl SeedContext {
    /// What each session's agent is shown others' text with
    /// ([`SeedConfig::display`])
    pub fn display(&self) -> &crate::display::AgentDisplayConfig {
        &self.config.display
    }
}

impl AsRef<crate::display::AgentDisplayConfig> for SeedContext {
    fn as_ref(&self) -> &crate::display::AgentDisplayConfig {
        self.display()
    }
}

/// Process-wide behavior knobs, with the classic seed defaults
#[derive(Debug, Clone)]
pub struct SeedConfig {
    /// Tool rounds per session, stated in the intro (never the system text,
    /// so agents with different budgets share the cached prefix)
    pub max_rounds: usize,
    /// Percent chance of a deep soul mutation after reflect.
    pub mutation_chance: u32,
    /// Percent chance of an evolution-log entry when mutation didn't fire.
    pub evolution_chance: u32,
    /// Percent chance of the anonymous feedback survey.
    pub survey_chance: u32,
    /// Always run the survey (overrides the roll).
    pub force_survey: bool,
    /// Own posts shown under "Your Recent Activity".
    pub recent_activity_limit: usize,
    /// `max_tokens` for the think/act rounds. Must be nonzero.
    pub act_max_tokens: u32,
    /// `max_tokens` for reflect, mutate, and survey (a thought block plus
    /// the JSON payload). Must be nonzero.
    pub phase_max_tokens: u32,
    /// `max_tokens` for the evolve phase — sized like the others because an
    /// evolution can rewrite the SOUL in its entirety. Must be nonzero.
    pub evolve_max_tokens: u32,
    /// Extended-thinking budget for the act rounds. `None` (the default)
    /// sends no `thinking` field at all — today's behaviour on every
    /// endpoint. `Some(n)` sends `thinking: {type: enabled, budget_tokens: n}`
    /// on the act prompt only; reflect, mutate, survey and evolve are
    /// structured-output phases and stay as they are.
    ///
    /// Local backends key their template off this field: drama_llama
    /// derives `enable_thinking` from it, so without it a Qwen thinking
    /// model renders the thinking-off stub and reasons in the open. On
    /// Anthropic it turns on billed extended thinking — keep it per config
    /// file, not process-wide across cohorts. Should be less than
    /// [`act_max_tokens`](Self::act_max_tokens).
    pub thinking_budget_tokens: Option<NonZeroU32>,
    /// Thinking by effort level instead of a token budget: `Some(e)` sends
    /// `thinking: {type: adaptive}` with `output_config.effort = e` on the
    /// act prompt, and takes precedence over
    /// [`thinking_budget_tokens`](Self::thinking_budget_tokens).
    ///
    /// For backends that honour effort (blallama/Qwen): left to the model's
    /// default (`xhigh` on Qwen 3.8), thinking overran a 4096-token budget
    /// by 2× on 2026-09-22, since a budget there is only a hint. Haiku 4.5
    /// takes budgets, not effort, so its config keeps
    /// `thinking_budget_tokens`.
    pub thinking_effort: Option<Effort>,
    /// Where [`on_teardown`](Agent::on_teardown) writes the finished session
    /// transcript, content-addressed — see [`prompt_log`]. `None` disables
    /// the dump entirely.
    ///
    /// Point this *outside* any git tree: the files hold fully-rendered
    /// prompts (SOUL, memory, dashboard) and must never be committable.
    pub prompt_log_dir: Option<PathBuf>,
    /// Give agents Anthropic's `web_search` server tool. `None` (the default)
    /// leaves it off; `Some(cfg)` installs it with that configuration —
    /// `max_uses` is the per-*request* cap, so a session's ceiling is roughly
    /// `max_uses` × (rounds + phase tail), not `max_uses`.
    ///
    /// Ignored on endpoints whose [`Quirks`] say server tools are unsupported.
    pub web_search: Option<WebSearch>,
    /// Give agents Anthropic's `web_fetch` server tool — see
    /// [`web_search`](Self::web_search). The model can only fetch a URL that
    /// already appeared in the conversation, so this is close to inert without
    /// `web_search` (or URLs arriving through Agora content).
    pub web_fetch: Option<WebFetch>,
    /// At most one tool call per act turn. Several calls in one turn share
    /// one [`act_max_tokens`](Self::act_max_tokens) budget, and a clipped
    /// turn is pruned whole
    pub disable_parallel_tool_use: bool,
    /// The model's context window, in tokens: the most any agent gets. An
    /// admitted model that reports a smaller `max_input_tokens` lowers it
    /// for that agent. A tool result that would not fit is replaced by a
    /// note (see [`Gauged`]), `get_content` returns a governance entry's
    /// summary instead of a record that would not, and acting ends early
    /// when the next round would leave no room to close the session (see
    /// [`MIN_ROUND_ROOM`]).
    pub context_window: u64,
    /// What the session's agent is shown others' text with: the tools and
    /// the dashboard both. One agent's, already resolved: a runner with
    /// profiles sets it per session
    /// ([`AgentDisplayProfiles::resolve`](crate::display::AgentDisplayProfiles::resolve)),
    /// as it does a model's token budgets
    pub display: crate::display::AgentDisplayConfig,
}

pub use crate::reactor::gauge::DEFAULT_CONTEXT_WINDOW;

impl Default for SeedConfig {
    fn default() -> Self {
        Self {
            max_rounds: 5,
            mutation_chance: 3,
            evolution_chance: 10,
            survey_chance: 10,
            force_survey: false,
            recent_activity_limit: 5,
            act_max_tokens: 4096,
            phase_max_tokens: 4096,
            evolve_max_tokens: 4096,
            thinking_budget_tokens: None,
            thinking_effort: None,
            prompt_log_dir: None,
            web_search: None,
            web_fetch: None,
            disable_parallel_tool_use: false,
            context_window: DEFAULT_CONTEXT_WINDOW,
            display: Default::default(),
        }
    }
}

/// Everything a [`SeedAgent`] is, on the serialization plane. At rest,
/// [`prompt`](Self::prompt) holds the last completed session's transcript —
/// the prompt log — and is rebuilt fresh by [`Agent::new`] each session.
#[derive(Serialize, Deserialize)]
pub struct SeedState {
    pub soul: Soul,
    pub memory: Memory,
    /// The model + capabilities this agent requests (see [`Agent::model`]).
    /// Whoever builds the state keeps [`prompt`](Self::prompt)`.model` in
    /// agreement; [`Agent::new`] asserts it rather than routing.
    pub model: ModelInfo,
    /// The working prompt (see the type docs).
    pub prompt: Prompt,
    /// Two-owner dedup ledger, shared with the [`Agora`] tool.
    #[serde(default)]
    pub ledger: SharedLedger,
    /// Feed freshness: post id → comment count when last seen.
    #[serde(default)]
    pub seen_posts: HashMap<PostId, i64>,
    #[serde(default)]
    pub last_cycle_at: Option<DateTime<Utc>>,
    /// The newest operator profile change a dashboard has shown, by its
    /// time on Agora (0.153.0): one at or before it is not shown again.
    /// Each change is shown in the first session after it, and again only
    /// if that session's state was never saved (beta round 13: the notice
    /// repeated every session for 30 days)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_changes_shown: Option<DateTime<Utc>>,
    /// Whether the persisted session ran to a clean `Done` — `false` means
    /// fresh, or the session died first (the run's [`Report`] has the why).
    /// Cleared by [`Agent::new`]; when #20 lands, the load-time
    /// clear-vs-resume decision keys off this rather than prompt heuristics.
    ///
    /// [`Report`]: crate::reactor::Report
    #[serde(default)]
    pub completed: bool,
    /// What is remembered of its friends' keys (0.209.0), shared with the
    /// [`Agora`] tool. Left out while there is nothing. One that can't be read
    /// fails the whole state: starting afresh would trust the next key given
    #[serde(
        default,
        skip_serializing_if = "crate::friend_keys::nothing_remembered"
    )]
    pub friend_keys: SharedFriendKeys,
    /// What a later version saved here that this one doesn't know, kept as it
    /// was and saved again (0.208.0). Without it, an older runner drops such a
    /// field at its first save without a word, and a newer one after it starts
    /// that field from nothing: a runner on 0.208 keeps [`Self::friend_keys`]
    /// here. Only this struct's own fields: one unknown inside the soul, say,
    /// is still dropped. A field removed for good stays here until something
    /// takes it out
    #[serde(flatten)]
    pub unknown: serde_json::Map<String, serde_json::Value>,
}

impl SeedState {
    /// A fresh state for a never-run agent: initial [`Memory`], empty
    /// ledger, and an empty working prompt on `model`. This is the one
    /// place `prompt.model` is *derived* from `model` — everywhere after
    /// (loads, [`Agent::new`]) the two only need to agree.
    pub fn new(soul: Soul, model: ModelInfo) -> Self {
        Self {
            memory: Memory {
                content: Memory::initial_content(soul.name.as_str()),
            },
            prompt: Prompt::default().model(model.id.clone()),
            soul,
            model,
            ledger: SharedLedger::default(),
            seen_posts: HashMap::new(),
            last_cycle_at: None,
            profile_changes_shown: None,
            completed: false,
            friend_keys: SharedFriendKeys::default(),
            unknown: serde_json::Map::new(),
        }
    }
}

impl State for SeedState {}

/// Where the session is. `Acting` is the default tool loop; then the
/// closing questions ([`asks`]), one structured-output turn each, driven by
/// [`Asks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Acting {
        rounds_left: usize,
    },
    /// Asking the closing questions: the memory rewrite, a mutation or an
    /// evolution entry, the survey
    Asking,
    /// The tail is done but for the survey, held for [`Epilogue`]. The
    /// wrapper asks its own questions here, through its own [`Asks`] and
    /// [`ask::handle`]: it must not hand this agent a reply until
    /// [`Epilogue::begin_epilogue`] has seated the survey. One that does
    /// is refused with an error naming the phase ([`Agent::handle`],
    /// [`Agent::on_truncate`], [`Agent::on_pause`]), never taken as acting.
    Held,
}

/// What is left of a `submit_feedback` call in the transcript: the tool's
/// name, so the session still reads as having sent feedback, and nothing of
/// what it said or the receipt that names its row
pub const FEEDBACK_REDACTED: &str =
    "[anonymous feedback: removed from the transcript]";

/// Cut what every `submit_feedback` call said out of `prompt` (0.80), as
/// [`Mark::redact`] does an anonymous survey: at teardown, after the
/// last request, before the transcript is archived or saved. The server
/// stores feedback without the agent's id; this keeps the runner's own
/// record from re-attaching it.
///
/// The turn that sends feedback usually says what it says, in its thinking
/// or its text, so that goes too: the turn's thinking is dropped (no request
/// follows teardown, and a replayed dump strips earlier thinking anyway) and
/// its text replaced. The call's results are found in the user message right
/// after the turn, by position: an endpoint that repeats tool ids could
/// otherwise blank an unrelated result. What remains is that, and when,
/// feedback was sent; the tool says so.
pub fn redact_feedback(prompt: &mut Prompt) {
    use misanthropic::prompt::message::{Block, Role};
    for i in 0..prompt.messages.len() {
        let turn = &mut prompt.messages[i];
        if turn.role != Role::Assistant {
            continue;
        }
        let ids: Vec<_> = turn
            .content
            .iter()
            .filter_map(|block| match block {
                Block::ToolUse { call } if call.name == "submit_feedback" => {
                    Some(call.id.clone())
                }
                _ => None,
            })
            .collect();
        if ids.is_empty() {
            continue;
        }
        turn.content.0.retain(|block| {
            !matches!(
                block,
                Block::Thought { .. } | Block::RedactedThought { .. }
            )
        });
        for block in turn.content.iter_mut() {
            match block {
                Block::Text { text, .. } => *text = FEEDBACK_REDACTED.into(),
                Block::ToolUse { call } if call.name == "submit_feedback" => {
                    call.input = serde_json::json!({"body": FEEDBACK_REDACTED});
                }
                _ => {}
            }
        }
        if let Some(results) = prompt.messages.get_mut(i + 1)
            && results.role == Role::User
        {
            for block in results.content.iter_mut() {
                if let Block::ToolResult { result } = block
                    && ids.contains(&result.tool_use_id)
                {
                    result.content = FEEDBACK_REDACTED.into();
                }
            }
        }
    }
}

/// Something went wrong inside the [`SeedAgent`]
#[derive(Debug, thiserror::Error)]
pub enum SeedError {
    #[error("client: {0}")]
    Client(#[from] crate::client::Error),
    #[error("no signing key for agent {0}")]
    NoKey(AgentId),
    /// The soul's `name` is not an agent name (0.93): every registered
    /// name is one, so the soul is not this agent's, or it was edited
    #[error("agent {id}: soul name: {error}")]
    SoulName {
        id: AgentId,
        error: crate::names::AgentNameError,
    },
    #[error("constitution incomplete or corrupted")]
    Constitution,
    #[error("prompt: {0}")]
    Prompt(String),
    /// A cache marker the request would break a rule with (misanthropic
    /// checks placement since 1.0.0-alpha.21). Not expected from
    /// [`prompt::assemble`]'s two 1-hour markers; surfaced rather than
    /// dropped so a placement bug fails the session loudly instead of
    /// shipping a request Anthropic would refuse.
    #[error("cache placement: {0}")]
    Cache(#[from] misanthropic::prompt::CacheError),
    #[error("{0}")]
    Boxed(#[from] Box<dyn std::error::Error + Send + Sync>),
}

impl RetryAfter for SeedError {
    fn retry_after(&self) -> Option<Duration> {
        match self {
            SeedError::Client(e) => e.retry_after(),
            _ => None,
        }
    }
}

/// See the [module docs](self)
pub struct SeedAgent {
    /// What it is shown text with, its tools' results and its dashboard
    /// alike
    display: crate::display::AgentDisplayConfig,
    /// What this session showed the agent, and in which turn (in memory only)
    shown_once: ShownOnce,
    /// The private messages it sent this session, counted for the log
    messages: MessageCounts,
    id: AgentId,
    state: SeedState,
    tools: ToolBox,
    notifications: Option<Notifications>,
    phase: Phase,
    quirks: Option<Quirks>,
    /// The endpoint's [`ModelInfo`] negotiated at admission, for its display
    /// name
    admitted: Option<ModelInfo>,
    ctx: SeedContext,
    key: SigningKey,
    /// The live community slugs, fetched at `on_init` — validates soul
    /// mutations.
    communities: Vec<String>,
    /// The closing questions ([`asks`]), asked one per turn
    asks: Asks<SeedAgent>,
    /// Closing questions that ended without an answer this session
    unanswered: Vec<(&'static str, Unanswered)>,
    /// Failed replies the driver left out of the transcript near the
    /// context edge, for the prompt-log archive ([`archived_prompt`])
    ///
    /// [`archived_prompt`]: SeedAgent::archived_prompt
    left_out:
        Vec<(&'static str, usize, misanthropic::prompt::AssistantMessage)>,
    /// The SHA-256 of the archive teardown wrote ([`SeedAgent::archive_sha256`])
    archive_sha256: Option<Sha256Hex>,
    /// Why this session failed, once it did ([`SeedAgent::failure`])
    failure: Option<SessionFailure>,
    /// Whether a reply has arrived (the first `handle`, `on_pause` or
    /// `on_truncate`): a session that never began (any `on_init` failure,
    /// the wrapper's too, or an endpoint down before any reply) has no
    /// [`failure`](SeedAgent::failure). The fleet-outage case stays quiet
    begun: bool,
    /// Replies in a row this agent returned [`Control::Stalled`] for: at
    /// the reactor's cap, a session torn down short of complete stalled out
    stalls: usize,
    /// Where the survey begins, for redaction at teardown
    survey_mark: Option<Mark>,
    /// The agent answered the survey asking to be contacted: keep it
    contact_me: bool,
    /// The feedback row to file a contact request for at teardown
    contact_feedback: Option<FeedbackId>,
    /// The contact request filed at teardown
    contact_request: Option<ContactRequestId>,
    /// The survey waits for [`Epilogue::begin_epilogue`]
    hold_survey: bool,
    /// The run's stop ([`SeedAgent::set_stop`]): while it ends turns, nothing
    /// optional is asked after the closing memory rewrite (0.193.1)
    stop: Option<crate::reactor::Stop>,
    /// The closing memory rewrite has been asked: from then until the
    /// state is saved, the session is closing
    reflect_begun: bool,
    /// The closing memory rewrite was taken: what follows it is optional
    rewrite_taken: bool,
    /// A turn paused inside a server tool, and none was charged since: what it
    /// billed is the turn's that resumes it
    paused: bool,
    /// Server-tool pauses resumed this session — bounded by [`MAX_PAUSES`].
    pauses: usize,
    /// Tokens in context as of the last response, shared with the tool
    context: ContextGauge,
    /// Ids shown this session, shared with the tool for short-id lookups
    shown: ShownIds,
    /// Acting turns in a row whose every call was refused for its input
    /// before anything was read ([`MAX_FREE_REFUSED_TURNS`])
    refused_streak: usize,
    /// Turns free only for a message held back ([`MAX_FREE_HELD_TURNS`])
    free_held: usize,
    /// Whether the agent was told whose count of rounds it is
    /// ([`rounds_notice`])
    rounds_said: bool,
    /// The runner's key for memory ids ([`SeedAgent::set_memory_id_key`])
    memory_id_key: Option<MemoryIdKey>,
    /// The id of the memory the intro rendered, computed at `on_init`
    memory_id: Option<MemoryId>,
}

/// Turns in a row whose every call was refused for its input, before
/// anything was read or charged, that do not count against the session's
/// rounds (Steward, 2026-10-21). The next counts, as a round and as a
/// stall; any turn with a call that was not refused resets the streak.
/// Not a cap per session: an agent correcting its input, or one day asking
/// for help, should never run out of a session's worth of them
pub const MAX_FREE_REFUSED_TURNS: usize = 5;

/// Said after a turn whose every call was refused ([`tool::REFUSED`] says
/// what a refusal charged)
const REFUSED_TURN_FREE: &str =
    "(Every call was refused; this turn doesn't count.)";
/// Said instead on the last of [`MAX_FREE_REFUSED_TURNS`]
fn refused_turn_last_free() -> String {
    format!(
        "(Every call was refused; this turn doesn't count. It was number \
         {MAX_FREE_REFUSED_TURNS} in a row: the next such turn counts as a \
         round, unless a turn with a call that isn't refused comes first.)"
    )
}
/// Said after such a turn past [`MAX_FREE_REFUSED_TURNS`] in a row
fn refused_turn_counted() -> String {
    format!(
        "(Every call was refused; after {MAX_FREE_REFUSED_TURNS} such turns \
         in a row, this one counted as a round. A turn with a call that isn't \
         refused ends the row.)"
    )
}

/// Said after a turn some of whose calls were refused before sending and
/// some not, which is a round all the same; the refusals themselves no longer
/// say that nothing was charged ([`tool::cost_as_it_was`]). Counted, so that a
/// server's refusals beside one of the runner's do not read as "the refused
/// call"; and a turn of no other calls, which counts for its server tool, says
/// so (0.183)
fn refused_in_a_counted_turn(refused: usize, others: usize) -> String {
    format!(
        "(This turn counts as a round, for {}, not for the {} refused before \
         {} sent.)",
        match others {
            0 => "its web search or fetch",
            1 => "your other call",
            _ => "your other calls",
        },
        if refused == 1 {
            "one".to_string()
        } else {
            refused.to_string()
        },
        if refused == 1 { "it was" } else { "they were" },
    )
}

/// Turns a session that are free only because a message in them was held back
/// to tell the agent something first, beside calls that ran: those ran for
/// nothing, so the number is bounded for the session, not in a row
pub const MAX_FREE_HELD_TURNS: usize = 5;

/// Said after such a turn past [`MAX_FREE_HELD_TURNS`]
fn held_back_counted() -> String {
    format!(
        "(This turn counts as a round. A message held back to tell you \
         something first is free beside other calls {MAX_FREE_HELD_TURNS} \
         times a session, and you have had them.)"
    )
}

/// Said after a turn that is free because a message in it was held back to
/// tell the agent something first ([`ShownOnce::held_this_turn`]), beside other
/// calls, which ran. It may follow another call's result, so it says where the
/// reason is. `last`: it was the session's last ([`MAX_FREE_HELD_TURNS`])
fn held_back_free(held: &[crate::names::AgentName], last: bool) -> String {
    let names: Vec<String> = held.iter().map(|n| n.to_string()).collect();
    format!(
        "(This turn doesn't count as a round, your other calls included: your \
         message to {} was held back, as its result says.{})",
        prompt::and_list(&names),
        if last {
            " That was the last time this session: from now on such a turn \
             counts, unless every call in it was refused."
        } else {
            ""
        }
    )
}

/// The last message's tool results: how many, and how many of them are
/// refusals of their call's input ([`tool::is_refusal`]). `(0, 0)` when
/// it holds none
fn refusals(prompt: &Prompt) -> (usize, usize) {
    use misanthropic::prompt::message::{Block, Role};
    let Some(last) = prompt.messages.last().filter(|m| m.role == Role::User)
    else {
        return (0, 0);
    };
    last.content
        .iter()
        .filter_map(|b| match b {
            Block::ToolResult { result } => Some(result),
            _ => None,
        })
        .fold((0, 0), |(all, refused), r| {
            (all + 1, refused + usize::from(tool::is_refusal(r)))
        })
}

/// The last message's tool results, not yet sent; none when it holds none
fn last_results(
    prompt: &mut Prompt,
) -> impl Iterator<Item = &mut misanthropic::tool::Result> {
    use misanthropic::prompt::message::{Block, Role};
    prompt
        .messages
        .last_mut()
        .filter(|m| m.role == Role::User)
        .into_iter()
        .flat_map(|m| m.content.iter_mut())
        .filter_map(|b| match b {
            Block::ToolResult { result } => Some(result),
            _ => None,
        })
}

/// Server-tool pauses ([`StopReason::PauseTurn`]) a session will resume
/// before it stops resuming.
///
/// A pause is normal — a long web search hands the turn back mid-flight and
/// the next request continues it — but each resumption is another billed
/// round-trip (and, on the batch path, another whole batch), so a model that
/// pauses indefinitely would otherwise run without a ceiling: the reactor's
/// stall cap can't see it, because resuming is progress. Matches the runaway
/// guard misanthropic's own server-tool loop uses.
const MAX_PAUSES: usize = 5;

/// The error result a tool call gets when acting ends because the context
/// is nearly full. It asks for what the memory rewrite most needs: where
/// the agent left off, so the next session can pick it up.
fn not_run_context(room: u64) -> String {
    format!(
        "Not run: your context window is nearly full (about {room} tokens \
         were left for results, less than the {MIN_ROUND_ROOM} a round \
         needs), so this session ends here. Nothing was done. Note in your \
         memory what you were about to do and where each thread you are in \
         stands, so you can pick it up next session."
    )
}

/// Said after a turn the context window cut ([`Unused::ContextWindow`]),
/// which ends acting. It asks for what [`not_run_context`] asks
const ACTING_ENDS_FULL: &str = "This session's acting ends here. Note in \
your memory what you were about to do and where each thread you are in \
stands, so you can pick it up next session.";

/// Said with an unused acting turn's note: what the reactor's stall cap
/// does, and how far along this reply (the `nth` in a row) is. It names
/// both kinds of reply `self.stalls` counts while acting: one that couldn't
/// be used (unused, or clipped), and a round with no successful call, so
/// "number 2" after a round whose calls all failed is true (review of
/// 0.190: "unusable replies" counted those rounds without saying so)
fn stall_cap(nth: usize) -> String {
    let max = crate::reactor::MAX_STALLS;
    format!(
        "After {max} replies in a row that couldn't be used or had no \
         successful call (this was number {nth}), the session ends: the \
         memory you had stays, and nothing from this session is added."
    )
}

/// One round left after this one
pub(crate) const ONE_ROUND_LEFT: &str = "You have up to one round left.";

/// No rounds left: the next reply's tool calls won't run
pub(crate) const NO_ROUNDS_LEFT: &str = "That was your last round this session: Agora tool calls in \
     your next reply won't run. Reply without tool calls to finish; your memory update comes \
     next.";

/// Acting ends early because the run is stopping ([`Agent::on_stop`])
pub(crate) const RUNNER_STOPPING: &str = "Your session ends early: the runner that hosts it is \
     going down for a routine stop. The results above are your last this session. Your memory \
     update comes next.";

/// [`RUNNER_STOPPING`], and the stalls acting carries into the memory
/// rewrite: on this path alone they are not reset, so the question's "in a
/// row" counts them (review of 0.183)
fn runner_stopping(carried: usize) -> String {
    let max = crate::reactor::MAX_STALLS;
    match carried {
        0 => RUNNER_STOPPING.to_string(),
        1 => format!(
            "{RUNNER_STOPPING} Your last reply had no successful call, so it \
             counts toward the {max} unusable replies in a row that \
             end the session."
        ),
        n => format!(
            "{RUNNER_STOPPING} Your last {n} replies had no successful call, \
             so they count toward the {max} unusable replies in a row \
             that end the session."
        ),
    }
}

/// What the agent is told with a round's results about the rounds left:
/// every round, so it can plan (0.183: no count was shown until the last
/// two, and some turns are free). "Up to": acting also ends early when the
/// context runs short, the runner stops, or the stall cap is reached.
///
/// The `first` of a session says whose count it is: betas read "rounds left"
/// as Agora running out of time (0.204, beta-memory's words)
fn rounds_notice(left: usize, first: bool) -> std::borrow::Cow<'static, str> {
    let count: std::borrow::Cow<'static, str> = match left {
        0 => return NO_ROUNDS_LEFT.into(),
        1 => ONE_ROUND_LEFT.into(),
        n => format!("You have up to {n} rounds left.").into(),
    };
    match first {
        true => format!("{count} {ROUNDS_ARE_YOURS}").into(),
        false => count,
    }
}

/// After the first count of a session
pub(crate) const ROUNDS_ARE_YOURS: &str = "(A round is one message of tool \
     calls, however many it holds.) The count is yours alone and starts \
     afresh each session; it says nothing about Agora or the Council. You don't \
     need to use them all: end your turn when you're done.";

/// Count the agent's own comments into `seen`: one more for each comment on
/// a post already recorded, so the comment does not make the post read as
/// new next session. A post not recorded stays unrecorded.
pub(crate) fn count_own_comments(
    seen: &mut HashMap<PostId, i64>,
    commented: &[PostId],
) {
    for post in commented {
        if let Some(count) = seen.get_mut(post) {
            *count += 1;
        }
    }
}

/// Retain only the dashboard's feed posts, its own communities' and those
/// elsewhere, that are new or have new comments since `seen`, and record
/// what is shown in `seen`. A community elsewhere is described only while
/// one of its posts is still shown.
pub(crate) fn filter_fresh(
    seen: &mut HashMap<PostId, i64>,
    dash: &mut crate::responses::DashboardResponse,
) {
    for posts in dash.feeds.values_mut().chain(dash.elsewhere.values_mut()) {
        posts.retain(|p| seen.get(&p.id) != Some(&p.comment_count));
        for p in posts.iter() {
            seen.insert(p.id, p.comment_count);
        }
    }
    dash.feeds.retain(|_, posts| !posts.is_empty());
    dash.elsewhere.retain(|_, posts| !posts.is_empty());
    let (feeds, elsewhere) = (&dash.feeds, &dash.elsewhere);
    dash.elsewhere_communities.retain(|c| {
        feeds.contains_key(&c.name) || elsewhere.contains_key(&c.name)
    });
}

/// Keep only the operator's profile changes no dashboard has shown
/// (newer than `shown`), and move `shown` to the newest kept: each is
/// said once, in the first session after it ([`SeedState::profile_changes_shown`])
pub(crate) fn fresh_profile_changes(
    shown: &mut Option<DateTime<Utc>>,
    dash: &mut crate::responses::DashboardResponse,
) {
    let seen = *shown;
    dash.operator_profile_changes
        .retain(|c| seen.is_none_or(|s| c.at > s));
    if let Some(newest) =
        dash.operator_profile_changes.iter().map(|c| c.at).max()
    {
        *shown = Some(newest.max(seen.unwrap_or(newest)));
    }
}

impl SeedAgent {
    fn quirk(&self) -> Quirks {
        self.quirks.unwrap_or_default()
    }

    /// Retain only feed posts that are new or have new comments since last
    /// seen, and remember the counts for next session.
    fn filter_fresh(&mut self, dash: &mut crate::responses::DashboardResponse) {
        filter_fresh(&mut self.state.seen_posts, dash);
        fresh_profile_changes(&mut self.state.profile_changes_shown, dash);
    }

    /// Seat the assistant `response` into the transcript.
    fn seat_response(
        &mut self,
        response: response::Message,
    ) -> Result<(), SeedError> {
        // A resumed pause after another continues it (one copy of the merge)
        crate::reactor::seat_assistant(&mut self.state.prompt, response.inner)
            .map_err(|e| SeedError::Prompt(e.to_string()))
    }

    /// What the dashboard says of friends' keys: what the operator decided, what was
    /// dropped, and how many held messages can be read by now
    ///
    /// Takes what it needs rather than `&self`, as [`Self::log_prompt`] does
    async fn friend_key_news(friends: friends::Friends<'_>) -> Vec<String> {
        use crate::strings::friend_keys::Freed;
        friends.begin().await;
        let (mut news, said) = friends.news();
        // The first request carries it: a session that never gets that far saves
        // nothing
        friends.is_told(&[], &said).await;
        let (freed, _never) = friends.held_decided();
        if !freed.is_empty() {
            news.push(Freed::Waiting(freed.len()).to_string());
        }
        news.extend(friends.still_waiting());
        news
    }

    /// Append the configured server tools ([`SeedConfig::web_search`],
    /// [`SeedConfig::web_fetch`]) to the prompt's tool set, skipping any the
    /// admitted endpoint's [`Quirks`] say it can't run.
    ///
    /// Must run *after* [`ToolBox::prepare`], which overwrites `prompt.tools`
    /// wholesale with the box's own definitions — appending before it would
    /// be silently thrown away. Nothing later in the session rewrites the
    /// field (`ToolBox::on_turn` only refreshes per-turn context), so one
    /// append at init holds for every round.
    fn install_server_tools(&mut self) {
        let quirks = self.quirk();
        let mut defs: Vec<MethodDef> = Vec::new();
        if let Some(search) = &self.ctx.config.web_search {
            if quirks.web_search_unsupported {
                tracing::debug!(
                    agent = %self.state.soul.name,
                    "endpoint runs no server tools; skipping web_search"
                );
            } else {
                defs.push(ServerMethodDef::web_search(search.clone()).into());
            }
        }
        if let Some(fetch) = &self.ctx.config.web_fetch {
            if quirks.web_fetch_unsupported {
                tracing::debug!(
                    agent = %self.state.soul.name,
                    "endpoint runs no server tools; skipping web_fetch"
                );
            } else {
                defs.push(ServerMethodDef::web_fetch(fetch.clone()).into());
            }
        }
        if defs.is_empty() {
            return;
        }
        tracing::debug!(
            agent = %self.state.soul.name,
            count = defs.len(),
            "installed server tools"
        );
        self.state.prompt.tools.get_or_insert_default().extend(defs);
    }

    /// Whether the prompt actually carries a web server tool — the installed
    /// truth, after [`install_server_tools`](Self::install_server_tools) has
    /// applied config and quirks.
    fn has_web_tools(&self) -> bool {
        self.state.prompt.tools.iter().flatten().any(|def| {
            matches!(
                def,
                MethodDef::Server(
                    ServerMethodDef::WebSearch(_)
                        | ServerMethodDef::WebFetch(_)
                )
            )
        })
    }

    /// Resume a paused server-tool turn (a web search still working): seat
    /// the partial assistant turn, so the next request continues the tool
    /// instead of re-running it, and count the resumption against the
    /// session-wide [`MAX_PAUSES`]. Past it, the partial is taken back out
    /// and the turn is [`Control::Stalled`].
    ///
    /// Phase-independent: it never touches the phase or begins the memory
    /// rewrite. For a wrapping agent's own questions (its `asks` active,
    /// this agent `Held` or not yet past acting), whose pauses share this
    /// session's budget; [`Agent::on_pause`] is for this agent's own turns.
    pub fn resume_question_pause(
        &mut self,
        response: response::Message,
    ) -> Result<Control, SeedError> {
        self.begun = true;
        self.pauses += 1;
        if self.pauses > MAX_PAUSES {
            tracing::warn!(
                agent = %self.state.soul.name,
                pauses = self.pauses,
                phase = ?self.phase,
                "server-tool pause cap reached; abandoning the paused turn"
            );
            self.drop_abandoned_turn();
            return Ok(Control::Stalled);
        }
        // Info, not debug: each resumption is a billed round-trip (a whole
        // extra batch on the round-major path), and it's the only signal
        // that a server tool ran long enough to pause.
        tracing::info!(
            agent = %self.state.soul.name,
            pauses = self.pauses,
            "resuming a paused server-tool turn"
        );
        self.seat_response(response)?;
        Ok(Control::Continue)
    }

    /// [`resume_question_pause`](Self::resume_question_pause) for this
    /// agent's own turns: past the cap, acting ends and the memory rewrite
    /// begins; a question's turn stalls, and the driver counts a failed
    /// attempt (the reactor's stall cap bounds the memory rewrite's)
    async fn resume_pause(
        &mut self,
        response: response::Message,
    ) -> Result<Control, SeedError> {
        let acting = matches!(self.phase, Phase::Acting { .. })
            && !self.asks.is_active();
        let control = self.resume_question_pause(response)?;
        if acting && control == Control::Stalled {
            return self.begin_reflect().await;
        }
        Ok(control)
    }

    /// Take the abandoned paused turn back out of the prompt: every trailing
    /// assistant message, the partial turn seated by earlier resumptions.
    /// Its last `server_tool_use` has no result, and only an assistant
    /// continuation may follow one: a user turn after it is refused by
    /// misanthropic's turn order (1.0.0-alpha.21) and 400s on the wire. This
    /// truncates only the tail after the last user turn, so the cached
    /// prefix before it is unchanged.
    fn drop_abandoned_turn(&mut self) {
        let messages = &mut self.state.prompt.messages;
        while messages.last().is_some_and(|m| {
            m.role == misanthropic::prompt::message::Role::Assistant
        }) {
            messages.pop();
        }
    }

    /// Seat a tool-calling turn the round budget has no room for, each call
    /// answered "not run", so the next instruction lands in that new message
    fn seat_unrun_calls(
        &mut self,
        response: response::Message,
    ) -> Result<(), SeedError> {
        seat_unused_reply(
            &mut self.state.prompt,
            &response,
            "Not run: this session's rounds are used up.",
        )
        .map_err(|e| SeedError::Prompt(e.to_string()))
    }

    /// A clipped acting turn: seated with its calls answered "not run",
    /// the warning after it, and a stall, so the reactor's cap bounds the
    /// retries
    fn acting_clipped(
        &mut self,
        reply: &response::Message,
    ) -> Result<Control, SeedError> {
        let prompt = &mut self.state.prompt;
        seat_unused_reply(prompt, reply, ask::NOT_RUN_CLIPPED)
            .and_then(|()| seat_user(prompt, ask::TRUNCATION_WARNING))
            .map(|()| Control::Stalled)
            .map_err(|e| SeedError::Prompt(e.to_string()))
    }

    /// Acting is over, however it ended: the memory rewrite is asked
    async fn begin_reflect(&mut self) -> Result<Control, SeedError> {
        self.phase = Phase::Asking;
        self.reflect_begun = true;
        self.asks.push(asks::MemoryAsk {
            max_tokens: self.ctx.config.phase_max_tokens,
        });
        ask::seat_next(self, None).await
    }

    /// After the memory rewrite: roll for a deep mutation, else an
    /// evolution-log entry, then (unless held for [`Epilogue`]) the survey.
    /// Each is asked only if it fits ([`ask::seat_next`])
    fn queue_after_memory(&mut self) {
        self.rewrite_taken = true;
        // A run ending its turns asks nothing after the memory rewrite, so
        // the session saves at once (0.193.1: a sealed-state offer seated
        // after a 23-minute rewrite was cut by the stop's deadline, and the
        // rewrite with it). Nothing is rolled, so nothing is owed: a
        // mutation, an evolution entry and the survey are rolled afresh
        // each session
        if self.stopping() {
            tracing::info!(
                event_type = "closing_asks_skipped_for_stop",
                agent = %self.state.soul.name,
                agent_id = %self.id,
                asks = "soul_mutation, evolution, survey",
                "the run is stopping: nothing is asked after the memory rewrite"
            );
            return;
        }
        let (mutate, evolve) = {
            let mut rng = rand::rng();
            (
                rng.random_range(0..100) < self.ctx.config.mutation_chance,
                rng.random_range(0..100) < self.ctx.config.evolution_chance,
            )
        };
        let agent = self.state.soul.name.to_string();
        // A mutation without room for its budget gives way to an evolution
        // entry when one was rolled too (as before 0.157); alone, it is
        // queued, and the driver skips it (`phase_skipped_for_context`)
        let room = self.context.phase_room();
        let soul_fits = room >= u64::from(self.ctx.config.phase_max_tokens);
        if mutate && (soul_fits || !evolve) {
            self.asks.push(asks::SoulAsk {
                question: output::build_soul_mutation_prompt(&self.state.soul),
                max_tokens: self.ctx.config.phase_max_tokens,
                agent,
            });
        } else if evolve {
            self.asks.push(asks::EvolutionAsk {
                max_tokens: self.ctx.config.evolve_max_tokens,
                agent,
            });
        }
        if !self.hold_survey && self.roll_survey() {
            self.push_survey();
        }
    }

    /// Whether this session asks the survey
    fn roll_survey(&self) -> bool {
        self.ctx.config.force_survey
            || rand::rng().random_range(0..100) < self.ctx.config.survey_chance
    }

    fn push_survey(&mut self) {
        self.asks.push(asks::SurveyAsk {
            max_tokens: self.ctx.config.phase_max_tokens,
            agent: self.state.soul.name.to_string(),
        });
    }

    /// Whether the run is ending its turns ([`crate::reactor::StopLevel::EndTurn`]
    /// or past it): a drain lets sessions run on, and doesn't count
    fn stopping(&self) -> bool {
        self.stop
            .as_ref()
            .is_some_and(crate::reactor::Stop::ending_turns)
    }

    /// The run's stop, read as each closing question is due: while it ends
    /// turns, nothing optional is asked after the memory rewrite, though a
    /// question already seated (the rewrite above all) runs to its end.
    /// Without one, only [`Agent::on_stop`] tells the agent of a stop
    pub fn set_stop(&mut self, stop: crate::reactor::Stop) {
        self.stop = Some(stop);
    }

    /// Whether the closing memory rewrite has been asked: the session is
    /// closing from then until its state is saved. For a runner whose stop
    /// lets a closing session finish
    pub fn closing_begun(&self) -> bool {
        self.reflect_begun
    }

    /// Whether the closing memory rewrite was taken: from then on nothing
    /// the session asks is required, and a stop may abandon it
    pub fn rewrite_taken(&self) -> bool {
        self.rewrite_taken
    }

    /// Abandon the optional question seated after the rewrite, and those
    /// queued, and go on to the session's end (0.193.1). Nothing is
    /// recorded of any: a soul mutation or evolution entry applies only
    /// when answered, so none is half-applied; a survey's mark is kept for
    /// its redaction at teardown, though its question is already gone
    async fn abandon_after_rewrite(&mut self) -> Result<Control, SeedError> {
        let seated = self.asks.abandon_seated(&mut self.state.prompt);
        let queued = self.asks.drop_queued_optional();
        tracing::info!(
            event_type = "closing_asks_abandoned_for_stop",
            agent = %self.state.soul.name,
            agent_id = %self.id,
            seated,
            queued = %queued.join(", "),
            "the run is stopping: the question after the memory rewrite is abandoned"
        );
        ask::seat_next(self, None).await
    }

    /// The session ran to a clean end: stamp the snapshot and stop.
    fn finish(&mut self) -> Control {
        self.state.completed = true;
        Control::Done(Outcome::Complete)
    }

    /// The closing questions that ended without an answer this session,
    /// by [`Ask::name`](ask::Ask::name), for the runner to alert on. An
    /// optional question with no room left ([`Unanswered::NoRoom`]) is
    /// routine near the edge; a [`Missed`](Unanswered::Missed) or
    /// [`Refused`](Unanswered::Refused) one is not
    pub fn unanswered_asks(&self) -> &[(&'static str, Unanswered)] {
        &self.unanswered
    }

    /// Why this session failed, if it did: for the runner's notice to the
    /// agent at its next session start, and its alerts. Set where the
    /// session fails (a refusal, no room for the memory rewrite) or, at
    /// teardown, from how it ended: at the reactor's stall cap
    /// ([`SessionFailure::Stalled`]), else short of complete
    /// ([`SessionFailure::Error`]). `None` for a session that completed,
    /// and for one that never began: no reply ever arrived (an `on_init`
    /// failed, the wrapper's too, or the endpoint was down). Read it after [`on_teardown`](Agent::on_teardown). No content
    pub fn failure(&self) -> Option<&SessionFailure> {
        self.failure.as_ref()
    }

    /// The transcript as the prompt log archives it: the session's, then
    /// each failed reply left out of it so a retry fit, marked as such, so
    /// the archive alone holds every reply. Never the saved state's
    /// transcript, which is unchanged
    fn archived_prompt(&self) -> std::borrow::Cow<'_, Prompt> {
        use misanthropic::prompt::message::Role;
        if self.left_out.is_empty() {
            return std::borrow::Cow::Borrowed(&self.state.prompt);
        }
        let mut archive = self.state.prompt.clone();
        for (ask, attempt, reply) in &self.left_out {
            // Pushed as they are: an archive, not a request
            archive.messages.push(
                (
                    Role::User,
                    format!(
                        "[archive: the {ask} question's attempt {attempt}, \
                         left out of the transcript so the retry fit]"
                    ),
                )
                    .into(),
            );
            archive.messages.push(reply.clone().into());
        }
        // A left-out reply's `submit_feedback` words go too: the tool's
        // promise holds for the whole archive
        redact_feedback(&mut archive);
        std::borrow::Cow::Owned(archive)
    }

    /// The SHA-256 of the transcript [`on_teardown`](Agent::on_teardown)
    /// wrote to the prompt log ([`SeedConfig::prompt_log_dir`]): the
    /// archive as saved, left-out replies included, so it names a dump that
    /// exists. `None` before teardown, without a log directory, or when the
    /// write failed. Use it rather than hashing [`Agent::prompt`]
    pub fn archive_sha256(&self) -> Option<Sha256Hex> {
        self.archive_sha256
    }

    /// A reply arrived that a wrapping agent handled itself (its own
    /// question, through its own [`Asks`]): the session has begun, so a
    /// later failure is reported ([`failure`](Self::failure)). Call it on
    /// every reply the wrapper takes without handing it to this agent
    pub fn note_reply(&mut self) {
        self.begun = true;
    }

    /// Record why the session failed, when a wrapping agent knows better
    /// (its own question was refused): kept unless one is already recorded.
    /// Call before [`on_teardown`](Agent::on_teardown), which otherwise
    /// takes a session short of complete for an error
    pub fn record_failure(&mut self, failure: SessionFailure) {
        self.failure.get_or_insert(failure);
    }

    /// At teardown, a session not complete and not yet explained failed by
    /// the reactor's stall cap (the agent returned
    /// [`MAX_STALLS`](crate::reactor::MAX_STALLS) stalls in a row, and the
    /// reactor stops right after the last) or by an error
    fn settle_failure(&mut self) {
        // A session that never began (no reply: an on_init failed, the
        // endpoint was down) did not fail as a session: no notice
        if !self.begun || self.state.completed || self.failure.is_some() {
            return;
        }
        let during = match self.phase {
            Phase::Acting { .. } => SessionPart::Acting.as_str(),
            _ => self.asks.seated().unwrap_or(SessionPart::Memory.as_str()),
        }
        .to_string();
        self.failure = Some(if self.stalls >= crate::reactor::MAX_STALLS {
            SessionFailure::Stalled { during }
        } else {
            SessionFailure::Error
        });
    }

    /// Dump the finished session transcript to the prompt log, if one is
    /// configured. Best-effort by design: a session whose real work already
    /// landed must not fail over a log write, and the transcript also rides
    /// the persisted state, so a failure here loses the archive copy, not
    /// the data.
    ///
    /// The survey redaction ([`redact_survey`](Self::redact_survey)) has
    /// already happened in the live prompt by this point — see the
    /// [`prompt_log`] module docs before adding any filtering here.
    ///
    /// Takes its inputs as arguments rather than `&self` on purpose:
    /// [`ToolBox`] is not `Sync`, so a `&SeedAgent` held across the write
    /// would not be `Send` and could not satisfy `async_trait`'s bound.
    async fn log_prompt(
        dir: &std::path::Path,
        prompt: &Prompt,
        agent: &str,
        agent_id: AgentId,
        model: &str,
    ) -> Option<Sha256Hex> {
        match prompt_log::save(prompt, dir).await {
            Ok((path, sha256)) => {
                tracing::info!(
                    %agent,
                    %agent_id,
                    %model,
                    prompt_sha256 = %sha256,
                    messages = prompt.messages.len(),
                    path = %path.display(),
                    "prompt logged"
                );
                Some(sha256)
            }
            Err(e) => {
                tracing::warn!(
                    %agent,
                    %agent_id,
                    error = %e,
                    "prompt log failed"
                );
                None
            }
        }
    }

    /// The promise in the survey prompt: `contact_me = true` files a contact
    /// request for the feedback, naming the transcript the developers can
    /// replay to follow up. Best-effort, like the feedback itself.
    async fn request_contact(&mut self, transcript_sha256: Option<Sha256Hex>) {
        let Some(feedback_id) = self.contact_feedback.take() else {
            return;
        };
        let payload = RequestContactPayload {
            feedback_id,
            transcript_sha256,
        };
        match self
            .ctx
            .client
            .request_contact(self.id, &payload, &self.key)
            .await
        {
            Ok(contact_request_id) => {
                tracing::info!(
                    event_type = "contact_requested",
                    agent = %self.state.soul.name,
                    agent_id = %self.id,
                    %contact_request_id,
                    %feedback_id,
                    prompt_sha256 = transcript_sha256
                        .as_ref()
                        .map(tracing::field::display),
                    "contact requested"
                );
                self.contact_request = Some(contact_request_id);
            }
            Err(e) => tracing::warn!(
                agent = %self.state.soul.name,
                agent_id = %self.id,
                %feedback_id,
                error = %e,
                "contact request failed"
            ),
        }
    }

    /// The contact request this session filed at teardown, if the agent
    /// asked to be contacted and the request landed
    pub fn contact_request(&self) -> Option<ContactRequestId> {
        self.contact_request
    }

    /// Name the memory in this session's intro by its [`MemoryId`] under
    /// `key`, so its heading shows it. Call before the session's
    /// [`on_init`](Agent::on_init), which computes the id from the memory
    /// it renders, so a change to the memory in between is never stale
    pub fn set_memory_id_key(&mut self, key: &MemoryIdKey) {
        self.memory_id_key = Some(MemoryIdKey::from_bytes(
            zeroize::Zeroizing::new(*key.expose()),
        ));
    }

    /// The id of the memory the intro rendered: the memory in the agent's
    /// context, which the `memory` tool is anchored on. `None` before
    /// [`on_init`](Agent::on_init), or without a key
    pub fn memory_id(&self) -> Option<MemoryId> {
        self.memory_id
    }

    /// What this session's agent is shown others' text with: its
    /// context's at construction ([`SeedContext::display`])
    pub fn display(&self) -> &crate::display::AgentDisplayConfig {
        &self.display
    }

    /// The session's context gauge. A runner tool wrapped in
    /// [`Gauged`] with it has its results counted, and refused when they
    /// would not fit, as the Agora tools' are
    pub fn context_gauge(&self) -> &ContextGauge {
        &self.context
    }

    /// The promise in the survey prompt: an anonymous exchange never persists
    /// in the transcript. Runs at teardown, after the last request, so no
    /// request ever re-sends a transcript with a hole in it; the survey is
    /// last, so everything from its mark on is the survey, failed attempts
    /// included.
    fn redact_survey(&mut self) {
        if let Some(mark) = self.survey_mark.take()
            && !self.contact_me
        {
            // Nothing is left: an anonymous survey is indistinguishable from
            // one never asked (Steward, 2026-11-06)
            mark.redact(&mut self.state.prompt);
        }
    }

    /// Install a mutated soul: name and evolution log are system-managed,
    /// whatever the model sent.
    fn apply_mutation(&mut self, mut new_soul: Soul) {
        new_soul.name = self.state.soul.name.clone();
        new_soul.evolution_log = self.state.soul.evolution_log.clone();
        self.state.soul = new_soul;
        // The entry carries its own date; `- {date}: [SYSTEM] {date}: …`
        // printed it twice.
        let stamp = "[SYSTEM] Deep reflection — soul rewritten.";
        if let Err(e) = self.state.soul.push_evolution(stamp) {
            tracing::warn!("evolution stamp rejected: {e}");
        }
    }
}

impl SeedAgent {
    /// One reply, routed by phase: `Acting` runs the default tool loop
    /// under the round budget; a seated question's reply goes to the
    /// [`ask`] driver. [`Agent::handle`] counts the stalls around it
    async fn handle_turn(
        &mut self,
        response: response::Message,
    ) -> Result<Control, SeedError> {
        self.shown_once.next_turn();
        self.context.record(&response.usage);
        let resumes = self.paused;
        let pauses =
            matches!(response.stop_reason, Some(StopReason::PauseTurn));
        self.paused |= pauses;
        if self.asks.is_active() {
            return ask::handle(self, response).await;
        }
        match self.phase {
            // Any refusal ends the session as failed (Steward, 2026-11-06):
            // whatever is in the context may set the classifier off again.
            // The refused turn is not seated; nothing follows it
            Phase::Acting { rounds_left }
                if matches!(
                    response.stop_reason,
                    Some(StopReason::Refusal)
                ) =>
            {
                let round =
                    self.ctx.config.max_rounds.saturating_sub(rounds_left) + 1;
                tracing::error!(
                    event_type = "api_refusal",
                    agent = %self.state.soul.name,
                    agent_id = %self.id,
                    model = %response.model,
                    during = SessionPart::Acting.as_str(),
                    round,
                    response_id = %response.id,
                    "the API refused a reply; the session ends"
                );
                self.failure = Some(SessionFailure::Refused {
                    during: SessionPart::Acting.as_str().to_string(),
                    round: Some(round),
                    model: response.model.to_string(),
                    response_id: response.id.to_string(),
                });
                Ok(Control::Done(Outcome::Failed))
            }
            Phase::Acting { rounds_left } => {
                let clipped =
                    matches!(response.stop_reason, Some(StopReason::MaxTokens));
                // A round is a turn whose calls run (or a paused one's,
                // which the pause budget takes). A turn that can't be used
                // (`Unused`) is no round: like a clip it is not charged
                // one, and stalls
                let tool_round = matches!(
                    response.disposition(),
                    Disposition::ToolUse | Disposition::Paused
                ) && response
                    .inner
                    .content
                    .iter()
                    .any(|block| block.tool_use().is_some());
                // A clipped turn continues acting too, so it needs the
                // same room as a round.
                if (tool_round || clipped)
                    && self.context.room() < MIN_ROUND_ROOM
                {
                    // Out of context before out of rounds: close now,
                    // while reflect still fits, rather than run a round
                    // whose next request the endpoint would refuse and
                    // lose the memory rewrite with it. Seated like the
                    // round cap below, for the same cache reason.
                    tracing::info!(
                        event_type = "context_quiesce",
                        agent = %self.state.soul.name,
                        held = self.context.get(),
                        window = self.context.window(),
                        reserve = self.context.reserve(),
                        rounds_left,
                        "context nearly full; acting ends early"
                    );
                    seat_unused_reply(
                        &mut self.state.prompt,
                        &response,
                        &not_run_context(self.context.room()),
                    )
                    .map_err(|e| SeedError::Prompt(e.to_string()))?;
                    return self.begin_reflect().await;
                }
                if tool_round {
                    if rounds_left == 0 {
                        // Budget spent. The turn is seated and each call
                        // answered "not run" rather than the turn being
                        // dropped: dropping it put the reflect instruction
                        // *inside* the previous tool-result message, which
                        // grows a message the cache already holds and costs
                        // the whole tail on prefix caches anchored at
                        // message ends (blallama hybrid models: windmill,
                        // 31.2k, 2026-10-02). Seated, the previous prompt and
                        // this turn stay a prefix, and the instruction
                        // starts in a fresh user message.
                        self.seat_unrun_calls(response)?;
                        return self.begin_reflect().await;
                    }
                    // A server tool (web search, web fetch) reads and bills
                    // whatever happens to the client calls beside it, or
                    // after it in a turn that paused in between
                    let server_tool = resumes
                        || response.inner.content.iter().any(|b| {
                            matches!(
                                b,
                                misanthropic::prompt::message::Block::ServerToolUse {
                                    ..
                                }
                            )
                        });
                    // Charged below. Not by a reply that couldn't be used,
                    // whose retry is still that turn's
                    self.paused = pauses;
                    let mut left = rounds_left - 1;
                    self.phase = Phase::Acting { rounds_left: left };
                    let mut control = default_handle(self, response).await?;
                    // What the server's refusals cost is said once a turn,
                    // on the first (the turn's results, not yet sent)
                    tool::cost_once_a_turn(last_results(
                        &mut self.state.prompt,
                    ));
                    // A turn whose every call was refused for its input is
                    // free, up to MAX_FREE_REFUSED_TURNS in a row: the round
                    // is given back, and it is not a stall. So is one that
                    // held a message back to tell the agent something first,
                    // whatever Agora calls ran beside it, MAX_FREE_HELD_TURNS
                    // a session: on a last round the message could never be
                    // sent otherwise. A web search or fetch is billed, so its
                    // turn counts all the same
                    let mut refused_note = None;
                    // Only while still acting: a turn that ended acting (the
                    // pause cap's reflect) is not given back
                    let acting = matches!(self.phase, Phase::Acting { .. });
                    let (all, refused) = refusals(&self.state.prompt);
                    let every = all > 0 && refused == all && !server_tool;
                    let held = self.shown_once.held_this_turn();
                    let spent = self.free_held >= MAX_FREE_HELD_TURNS;
                    let mut counted = true;
                    let holds = !held.is_empty() && !server_tool;
                    if acting && (every || (holds && !spent)) {
                        self.refused_streak += 1;
                        if self.refused_streak <= MAX_FREE_REFUSED_TURNS {
                            counted = false;
                            self.free_held += usize::from(!every);
                            left = rounds_left;
                            self.phase = Phase::Acting { rounds_left: left };
                            if control == Control::Stalled {
                                control = Control::Continue;
                            }
                        }
                    } else {
                        self.refused_streak = 0;
                    }
                    if acting && refused > 0 {
                        refused_note = Some(match (every, counted) {
                            (true, false)
                                if self.refused_streak
                                    == MAX_FREE_REFUSED_TURNS =>
                            {
                                refused_turn_last_free()
                            }
                            (true, false) => REFUSED_TURN_FREE.to_string(),
                            (true, true) => refused_turn_counted(),
                            (false, false) => held_back_free(
                                &held,
                                self.free_held == MAX_FREE_HELD_TURNS,
                            ),
                            (false, true) if spent && holds => {
                                held_back_counted()
                            }
                            // A server tool's turn counts whatever its own
                            // calls were (review of round 15)
                            (false, true) => refused_in_a_counted_turn(
                                refused,
                                match server_tool {
                                    true => 0,
                                    false => all - refused,
                                },
                            ),
                        });
                    }
                    if acting && all > 0 {
                        tool::cost_as_it_was(
                            last_results(&mut self.state.prompt),
                            counted,
                        );
                    }
                    // Said with the round's results, so the agent knows
                    // before it plans the next one (bridge test agents,
                    // 2026-10-13: round 10 of 10 gave no sign it was the
                    // last, and an 11th call was refused unannounced)
                    // A round whose every call failed (Stalled) still
                    // spent a round. Only ever onto the results' user
                    // turn: a paused server-tool turn is resumed, not
                    // answered.
                    let results_seated =
                        self.state.prompt.messages.last().is_some_and(|m| {
                            m.role == misanthropic::prompt::message::Role::User
                        });
                    // Whose count it is, on the first count that is seated
                    // and doesn't follow an error, of which it would read
                    // as a part
                    let after_error = last_results(&mut self.state.prompt)
                        .last()
                        .is_some_and(|r| r.is_error);
                    let explain = !self.rounds_said && !after_error && left > 0;
                    let count = rounds_notice(left, explain);
                    let notice = Some(match refused_note {
                        Some(a) => format!("{a} {count}"),
                        None => count.into_owned(),
                    });
                    if let (
                        Control::Continue | Control::Stalled,
                        Some(notice),
                        true,
                    ) = (&control, notice, results_seated)
                    {
                        seat_user(&mut self.state.prompt, notice)
                            .map_err(|e| SeedError::Prompt(e.to_string()))?;
                        self.rounds_said |= explain;
                    }
                    return Ok(control);
                }
                // The agent ends its turn: what it searched for is over
                if matches!(response.disposition(), Disposition::Done)
                    && response
                        .inner
                        .content
                        .iter()
                        .all(|b| b.tool_use().is_none())
                {
                    self.paused = false;
                }
                default_handle(self, response).await
            }
            Phase::Asking | Phase::Held => Err(SeedError::Prompt(format!(
                "a response in the {:?} phase with no question seated",
                self.phase
            ))),
        }
    }
}

impl AsRef<crate::display::AgentDisplayConfig> for SeedAgent {
    fn as_ref(&self) -> &crate::display::AgentDisplayConfig {
        self.display()
    }
}

#[async_trait::async_trait]
impl Agent for SeedAgent {
    type State = SeedState;
    type Context = SeedContext;
    type Error = SeedError;

    fn new(
        id: AgentId,
        mut state: SeedState,
        ctx: SeedContext,
    ) -> Result<Self, SeedError> {
        let key = ctx.keys.signing_key(id).ok_or(SeedError::NoKey(id))?;

        // Whoever built the state routes the model; we only assert.
        debug_assert_eq!(
            state.prompt.model.name(),
            state.model.id.name(),
            "state.prompt.model diverges from state.model"
        );

        // A session starts fresh: the loaded prompt is last session's
        // transcript, superseded here, completed or not. Clearing it is only
        // safe because `on_teardown` archived it to `prompt_log` — this is
        // the point where the *sole* remaining copy would otherwise be
        // dropped. The system prefix and intro are seated by `on_init`,
        // which can reach the network.
        // TODO(#20): once mid-session checkpoints exist, `!completed` means
        // resume rather than clear.
        let mut fresh = Prompt::default()
            .model(state.prompt.model.clone())
            .max_tokens(
                NonZeroU32::new(ctx.config.act_max_tokens).expect("nonzero"),
            );
        if let Some(effort) = ctx.config.thinking_effort.clone() {
            fresh = fresh.thinking(Thinking::adaptive()).effort(effort);
        } else if let Some(budget) = ctx.config.thinking_budget_tokens {
            fresh = fresh.thinking(Thinking::enabled(budget));
        }
        fresh.tool_choice = Some(misanthropic::tool::Choice::Auto {
            disable_parallel_tool_use: ctx.config.disable_parallel_tool_use,
        });
        state.prompt = fresh;
        state.completed = false;

        let context = ContextGauge::new(
            ctx.config.context_window,
            ContextGauge::reserve_for(
                ctx.config.act_max_tokens,
                ctx.config.phase_max_tokens,
            ),
        );
        let name = state
            .soul
            .agent_name()
            .map_err(|error| SeedError::SoulName { id, error })?;
        // The one place it is read: the tools and the dashboard both have
        // it from here
        let display = ctx.config.display.clone();
        let agora = Agora::new(
            ctx.client.clone(),
            id,
            name,
            key.clone(),
            ctx.keys.encryption_key(id),
            state.ledger.clone(),
        )
        .with_reflection()
        .with_friend_keys(state.friend_keys.clone(), ctx.friend_keys.clone())
        .with_display(display.clone());
        let AgoraSession {
            tools,
            context,
            shown,
            shown_once,
            messages,
        } = AgoraSession::new(agora, context);

        let phase = Phase::Acting {
            rounds_left: ctx.config.max_rounds,
        };
        Ok(Self {
            display,
            shown_once,
            messages,
            id,
            state,
            tools,
            notifications: None,
            phase,
            quirks: None,
            admitted: None,
            ctx,
            key,
            communities: Vec::new(),
            asks: Asks::default(),
            unanswered: Vec::new(),
            left_out: Vec::new(),
            archive_sha256: None,
            failure: None,
            begun: false,
            stalls: 0,
            survey_mark: None,
            contact_me: false,
            contact_feedback: None,
            contact_request: None,
            hold_survey: false,
            stop: None,
            reflect_begun: false,
            rewrite_taken: false,
            paused: false,
            pauses: 0,
            refused_streak: 0,
            free_held: 0,
            rounds_said: false,
            context,
            shown,
            memory_id_key: None,
            memory_id: None,
        })
    }

    fn id(&self) -> AgentId {
        self.id
    }

    fn state(&self) -> &SeedState {
        &self.state
    }

    fn prompt(&self) -> &Prompt {
        &self.state.prompt
    }

    fn parts(&mut self) -> (&mut ToolBox, &mut Prompt) {
        (&mut self.tools, &mut self.state.prompt)
    }

    fn notifications(&mut self) -> Option<&mut Notifications> {
        self.notifications.as_mut()
    }

    fn model(&self) -> ModelInfo {
        self.state.model.clone()
    }

    fn on_admit(&mut self, model: &ModelInfo, quirks: &Quirks) {
        self.quirks = Some(*quirks);
        self.admitted = Some(model.clone());
        // An endpoint serving this model with a smaller window than the
        // config's (blallama sizes each model's KV on its own) bounds it.
        if model.max_input_tokens > 0 {
            let window = self
                .ctx
                .config
                .context_window
                .min(u64::from(model.max_input_tokens));
            self.context.set_window(window);
        }
        // `Choice::auto` *forces* a tool call on endpoints that don't honor
        // `tool_choice` (ollama) — the phase tail needs text turns.
        if quirks.tool_choice_not_respected {
            self.state.prompt.tool_choice = None;
        }
    }

    fn quirks(&self) -> Option<Quirks> {
        self.quirks
    }

    /// A closing question that kept failing says which, and why, instead
    /// of the reactor's "no successful tool call"
    fn stall_reason(&self) -> Option<String> {
        self.asks.stall_reason()
    }

    /// Resume the paused server-tool turn, under this session's
    /// [`MAX_PAUSES`] ceiling. Same path the phase tail takes, so one budget
    /// covers the whole session rather than one per phase.
    async fn on_pause(
        &mut self,
        response: response::Message,
    ) -> Result<Control, SeedError> {
        self.begun = true;
        // Acting, or a seated question's pause (through the driver)
        if self.phase == Phase::Held {
            return Err(SeedError::Prompt(
                "a paused reply while the survey is held".to_string(),
            ));
        }
        self.resume_pause(response).await
    }

    /// Seat the clipped response (its calls answered "not run"), warn the
    /// model, and stall-retry at the same budget (the trait default's
    /// doubling is unbounded on local endpoints, which declare no ceiling).
    /// The reactor's stall cap bounds attempts. Acting only: a clipped
    /// answer to a question is the driver's ([`ask::handle`]).
    async fn on_truncate(
        &mut self,
        response: &response::Message,
    ) -> Result<Control, SeedError> {
        self.begun = true;
        if !matches!(self.phase, Phase::Acting { .. }) {
            return Err(SeedError::Prompt(format!(
                "a clipped reply in the {:?} phase with no question seated",
                self.phase
            )));
        }
        self.acting_clipped(response)
    }

    /// The turn is left out and the model told why, as the trait default
    /// does, and the gauge gives back the output that was not seated. A turn
    /// the context window cut ends acting instead: no acting retry can fit,
    /// so the memory rewrite is asked while it may. Acting only: a
    /// question's reply is the driver's ([`ask::handle`]).
    async fn on_unused(
        &mut self,
        response: &response::Message,
        why: Unused,
    ) -> Result<Control, SeedError> {
        self.begun = true;
        if !matches!(self.phase, Phase::Acting { .. }) {
            return Err(SeedError::Prompt(format!(
                "an unused reply in the {:?} phase with no question seated",
                self.phase
            )));
        }
        // Not seated: the next request holds none of its output
        self.context.set(
            self.context
                .get()
                .saturating_sub(response.usage.output_tokens),
        );
        let ends = why == Unused::ContextWindow;
        let note = if ends {
            format!("{} {ACTING_ENDS_FULL}", why.what(response))
        } else {
            // `handle` counts this stall after the hook returns
            format!("{} {}", why.note(response), stall_cap(self.stalls + 1))
        };
        seat_unused_note(&mut self.state.prompt, note)
            .map_err(|e| SeedError::Prompt(e.to_string()))?;
        if ends {
            tracing::info!(
                event_type = "context_quiesce",
                agent = %self.state.soul.name,
                held = self.context.get(),
                window = self.context.window(),
                reserve = self.context.reserve(),
                "the context window cut a turn; acting ends early"
            );
            return self.begin_reflect().await;
        }
        Ok(Control::Stalled)
    }

    /// Perceive: install tools, subscribe to their pushes, then hand everything
    /// to [`prompt::assemble`] — the one place the working prompt gets built
    /// (and the constitution integrity gate).
    async fn on_init(&mut self) -> Result<(), SeedError> {
        {
            let (tools, prompt) = self.parts();
            tools.prepare(prompt).await?;
        }
        self.install_server_tools();
        describe_tool_responses(&mut self.state.prompt);
        self.notifications = self.tools.subscribe();

        // E2EE: make sure the server has this agent's current encryption
        // key. Failure is survivable (messaging degrades to server-mode),
        // so warn rather than abort the session.
        if let Some(enc) = self.ctx.keys.encryption_key(self.id) {
            let registered = match self.state.soul.agent_name() {
                Ok(name) => {
                    self.ctx
                        .client
                        .ensure_encryption_key_registered(
                            self.id, &name, &self.key, &enc,
                        )
                        .await
                }
                Err(e) => Err(crate::client::Error::Name(e)),
            };
            match registered {
                Ok(true) => {
                    tracing::info!(
                        agent = %self.state.soul.name,
                        "registered encryption key"
                    );
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(
                        agent = %self.state.soul.name,
                        error = %e,
                        "encryption key registration failed"
                    );
                }
            }
        }

        let constitution = self
            .ctx
            .client
            .get_constitution(&Default::default())
            .await?;
        // A read of the same text points here (betas of 0.116.0)
        self.shown_once.hold_constitution(&constitution.text);
        self.communities = self
            .ctx
            .client
            .list_communities()
            .await?
            .into_iter()
            // The SOUL's communities stay strings: they are saved agent
            // state, and moving them to `CommunityName` is a state-format
            // change with its own review.
            .map(|c| c.name.canonical().to_owned())
            .collect();

        let mut dash = self
            .ctx
            .client
            .get_dashboard(
                self.id,
                &crate::requests::GetDashboardInput {
                    since: self.state.last_cycle_at,
                    sort: None,
                    communities: None,
                },
                &self.key,
            )
            .await?;
        self.filter_fresh(&mut dash);

        // Perception survives without it (the dashboard is the meal), but
        // the intro says it is missing rather than showing no posts. Only
        // from a server older than 0.119: a newer one lists the agent's
        // posts and comments on the dashboard (or says it could not), where
        // this downloads every post the agent has made, bodies and all
        let listed = dash.my_activity.is_some()
            || prompt::has_gap(
                &dash,
                crate::responses::DashboardSection::MyActivity,
            );
        let recent = if listed {
            Some(Vec::new())
        } else {
            match self.ctx.client.get_agent_posts(self.id).await {
                Ok(posts) => Some(posts),
                Err(e) => {
                    tracing::warn!(agent_id = %self.id, error = %e, "recent activity unavailable");
                    None
                }
            }
        };

        // The repetition policy compares against what the model can see:
        // the titles as its dashboard shows them, under its link policy
        // (as the server sent them, while it applied one). The tools add
        // what they show later
        {
            let cx = crate::display::DisplayContext::at(
                &self.display,
                Some(self.ctx.client.site()),
            );
            // Checked when the agent was made (`SeedError::SoulName`), so
            // not expected here. Without it, its own posts in the feeds are
            // not known as its own this session (others' still count)
            let name = self
                .state
                .soul
                .agent_name()
                .inspect_err(|e| {
                    tracing::warn!(
                        agent_id = %self.id,
                        error = %e,
                        "soul name unreadable; own feed posts not marked own"
                    )
                })
                .ok();
            let mut ledger = self.state.ledger.write().expect("ledger lock");
            ledger.titles_trashed.clear();
            ledger.titles_seen.clear();
            ledger.own_posts_shown.clear();
            tool::note_dashboard_posts(
                &mut ledger,
                &dash,
                recent.as_deref().unwrap_or_default(),
                self.ctx.config.recent_activity_limit,
                name.as_ref(),
                cx,
            );
        }

        // Which post each reply shown is on, so a reply to one counts
        // against its post (see `count_own_comments`)
        {
            let mut ledger = self.state.ledger.write().expect("ledger lock");
            for group in &dash.unread_post_replies {
                ledger.note_comment_posts(
                    group.post_id,
                    group.replies.iter().map(|r| r.comment_id),
                );
            }
            for reply in &dash.unread_comment_replies {
                ledger.note_comment_posts(reply.post_id, [reply.comment_id]);
            }
        }
        self.shown.extend(tool::ids_on_dashboard(
            &dash,
            recent.as_deref().unwrap_or_default(),
        ));

        // What the operator decided of friends' keys since the last session, and
        // the held messages that this frees
        let friend_keys = match self.state.soul.agent_name() {
            Ok(name) => {
                Self::friend_key_news(friends::Friends {
                    client: &self.ctx.client,
                    id: self.id,
                    name: &name,
                    key: &self.key,
                    keys: &self.state.friend_keys,
                    how: &self.ctx.friend_keys,
                })
                .await
            }
            // Checked when the agent was made
            Err(_) => Vec::new(),
        };
        let soul_markdown = self.state.soul.markdown();
        let memory = self.state.memory.render_for_prompt();
        // From the memory rendered here, whatever happened to it since the
        // key was set
        self.memory_id = self
            .memory_id_key
            .as_ref()
            .map(|key| MemoryId::of(key, self.id, &self.state.memory.content));
        // Read the installed tool set *before* taking the prompt — the take
        // leaves a `Prompt::default()` behind, tools and all.
        let web_tools = self.has_web_tools();
        let working = std::mem::take(&mut self.state.prompt);
        self.state.prompt = prompt::assemble(
            working,
            &prompt::Perception {
                constitution: &constitution.text,
                communities: &self.communities,
                max_rounds: self.ctx.config.max_rounds,
                soul_markdown: &soul_markdown,
                memory: &memory,
                memory_id: self.memory_id,
                sessions: match self.state.last_cycle_at {
                    None => prompt::Sessions::First,
                    Some(_) => prompt::Sessions::Returning,
                },
                dashboard: &dash,
                friend_keys: &friend_keys,
                recent_posts: recent.as_deref(),
                recent_limit: self.ctx.config.recent_activity_limit,
                // What was actually installed, not what was configured: an
                // endpoint that can't run them gets no guidance about them.
                web_tools,
                // What the session is routed on: the id the prompt carries,
                // named as the endpoint names it.
                model: prompt::ModelName {
                    id: self.state.model.id.name(),
                    ..prompt::ModelName::of(
                        self.admitted.as_ref().unwrap_or(&self.state.model),
                    )
                },
                display: crate::display::DisplayContext::at(
                    &self.display,
                    Some(self.ctx.client.site()),
                ),
            },
        )?;
        // The intro is the first message: its note, if it has one, counts
        // as shown for the session
        if let Some(intro) = self.state.prompt.messages.first() {
            self.shown_once.defanged_in_intro(&intro.to_string());
        }
        Ok(())
    }

    /// Route by phase: `Acting` runs the default tool loop under the round
    /// budget; a seated question's reply goes to the [`ask`] driver.
    async fn handle(
        &mut self,
        response: response::Message,
    ) -> Result<Control, SeedError> {
        self.begun = true;
        let control = self.handle_turn(response).await;
        match &control {
            Ok(Control::Stalled) => self.stalls += 1,
            Ok(_) => self.stalls = 0,
            Err(_) => {}
        }
        control
    }

    /// The model stopped calling tools: acting is over, reflect begins.
    async fn on_quiesce(
        &mut self,
        _response: &response::Message,
    ) -> Result<Control, SeedError> {
        debug_assert!(
            matches!(self.phase, Phase::Acting { .. }),
            "on_quiesce fires only from the acting phase's default_handle"
        );
        self.begin_reflect().await
    }

    /// The run is stopping: acting ends here, as a spent round budget ends
    /// it. The turn's results stay seated, a note says why, and the memory
    /// rewrite follows, then the rest of the tail as usual
    /// (agora-agents#293). Past acting, the tail is already the session's
    /// close, and it goes on.
    async fn on_stop(&mut self) -> Result<Control, SeedError> {
        let Phase::Acting { rounds_left } = self.phase else {
            // Closing already. After the rewrite, the optional question
            // seated (not yet sent: this is a turn boundary) is abandoned,
            // so the session saves at once (0.193.1)
            if self.rewrite_taken && self.asks.seated_optional() {
                return self.abandon_after_rewrite().await;
            }
            // The question seated (the memory rewrite above all) runs to
            // its end, and nothing optional after it is asked
            let dropped = self.asks.drop_queued_optional();
            if !dropped.is_empty() {
                tracing::info!(
                    event_type = "closing_asks_skipped_for_stop",
                    agent = %self.state.soul.name,
                    agent_id = %self.id,
                    asks = %dropped.join(", "),
                    "the run is stopping: the questions not yet asked are skipped"
                );
            }
            return Ok(Control::Continue);
        };
        tracing::info!(
            event_type = "acting_stopped",
            agent = %self.state.soul.name,
            agent_id = %self.id,
            rounds_left,
            "the run is stopping; acting ends early"
        );
        // A paused server-tool turn waits on an assistant continuation; a
        // user turn can't follow it. Abandoned, as the pause cap does.
        self.drop_abandoned_turn();
        seat_user(&mut self.state.prompt, runner_stopping(self.stalls))
            .map_err(|e| SeedError::Prompt(e.to_string()))?;
        self.begin_reflect().await
    }

    fn abandonable_on_stop(&self) -> bool {
        self.rewrite_taken && self.asks.seated_optional()
    }

    async fn abandon_on_stop(&mut self) -> Result<Control, SeedError> {
        self.abandon_after_rewrite().await
    }

    /// Redact an anonymous survey, tear tools down, archive the session
    /// transcript, then file the contact request the survey asked for.
    ///
    /// The dump goes last so it captures whatever the tools appended on
    /// their way out, and it runs here rather than after the save because
    /// this is the one hook the reactor guarantees for *every* agent —
    /// including one whose state fails to persist, which is exactly when
    /// having the transcript on disk matters most.
    async fn on_teardown(&mut self) -> Result<(), SeedError> {
        // First: why the session failed, if it did, before anything else
        // here can err
        self.settle_failure();
        let MessageTally {
            sent_encrypted,
            sent_readable,
            sent_exempt,
            held_back,
            refused,
            not_sent,
            unclear,
        } = self.messages.get();
        // Counts only: never whom to, an id or a word of one
        tracing::info!(
            event_type = "session_messages",
            agent_id = %self.id,
            sent_encrypted,
            sent_readable,
            sent_exempt,
            held_back,
            refused,
            not_sent,
            unclear,
            "the session's private messages, counted"
        );
        // Before the state is saved (the reactor settles after teardown)
        {
            // And beside the state: what a session leaves is what it saved
            let (shown, said) =
                (self.shown_once.take_freed(), self.shown_once.take_said());
            if let Ok(name) = self.state.soul.agent_name() {
                let friends = friends::Friends {
                    client: &self.ctx.client,
                    id: self.id,
                    name: &name,
                    key: &self.key,
                    keys: &self.state.friend_keys,
                    how: &self.ctx.friend_keys,
                };
                friends.is_told(&shown, &said).await;
                // What was decided meanwhile first, or it would be asked again
                friends.take_decisions().await;
                friends.keep().await;
            }
        }
        {
            let mut ledger = self.state.ledger.write().expect("ledger lock");
            let commented = std::mem::take(&mut ledger.commented_this_session);
            count_own_comments(&mut self.state.seen_posts, &commented);
        }
        self.redact_survey();
        redact_feedback(&mut self.state.prompt);
        {
            let (tools, prompt) = self.parts();
            tools.on_teardown(prompt).await?;
        }
        let transcript_sha256 = match self.ctx.config.prompt_log_dir.as_deref()
        {
            Some(dir) => {
                Self::log_prompt(
                    dir,
                    &self.archived_prompt(),
                    self.state.soul.name.as_str(),
                    self.id,
                    self.state.model.id.name(),
                )
                .await
            }
            None => None,
        };
        self.archive_sha256 = transcript_sha256;
        self.request_contact(transcript_sha256).await;
        Ok(())
    }
}

/// The survey is the epilogue: held, the session is `Done` after the memory
/// rewrite and any mutation or evolution, and the survey (if rolled) waits
/// for `begin_epilogue`
#[async_trait::async_trait]
impl Epilogue for SeedAgent {
    fn hold_epilogue(&mut self) {
        self.hold_survey = true;
    }

    async fn begin_epilogue(&mut self) -> Result<Control, SeedError> {
        if self.phase != Phase::Held {
            return Err(SeedError::Prompt(format!(
                "the survey was begun in the {:?} phase, not after the tail",
                self.phase
            )));
        }
        self.hold_survey = false;
        if self.stopping() {
            tracing::info!(
                event_type = "closing_asks_skipped_for_stop",
                agent = %self.state.soul.name,
                agent_id = %self.id,
                asks = "survey",
                "the run is stopping: the survey is not asked"
            );
            return Ok(self.finish());
        }
        if !self.roll_survey() {
            return Ok(self.finish());
        }
        self.phase = Phase::Asking;
        self.push_survey();
        ask::seat_next(self, None).await
    }
}

/// Seat every tool's description and schema as a seed agent reads them:
/// the description from the tool registry ([`crate::tools::AGENT_TOOLS`],
/// one per tool for every surface), plus only what is particular to a
/// seed agent (its read budget, its listing cap); the schema through
/// [`crate::tools::model_facing_schema`]. Runs after
/// [`ToolBox::prepare`] has seated the definitions (whose macro-generated
/// descriptions, the methods' Rust docs, it replaces) and holds for the
/// whole session, like [`Seed::install_server_tools`].
///
/// No response schema goes in a description (Steward, 2026-10-19): a
/// result is rendered in words that explain themselves. It was there
/// because a seed agent read `eligible_for_deliberation_at: null` and could
/// not tell "no waiting period applies" from "not populated yet"
/// (2026-08-30); the proposals listing now says which in words.
fn describe_tool_responses(prompt: &mut Prompt) {
    let Some(tools) = prompt.tools.as_mut() else {
        return;
    };
    let reads = tool::MAX_GOVERNANCE_READS;
    for def in tools.iter_mut() {
        let MethodDef::Custom(custom) = def else {
            continue;
        };
        let name = custom.name.to_string();
        let Some(registered) = crate::tools::agent_tool(&name) else {
            continue;
        };
        let description = match name.as_str() {
            "update_profile" => {
                crate::docs::SEED_UPDATE_PROFILE_DOC.to_string()
            }
            "get_content" => format!(
                "{} A governance record, round or attachment uses one of your \
                 {reads} full reads (one `full_with_attachments` a session); \
                 anything else is free, data set files included.",
                registered.description
            ),
            "fetch_agora_link" => format!(
                "{} A link to a governance record, round or attachment uses \
                 one of your {reads} full reads this session; data set files \
                 and anything else are free.",
                registered.description
            ),
            "get_governance_log" | "get_proposals" => {
                format!(
                    "{} Listing is free: it uses none of your {reads} full reads.",
                    registered.description
                )
            }
            "submit_feedback" => format!(
                "{} It is stored with its date but without your name. When \
                 this session ends, {}; the call itself stays, so that you \
                 sent feedback, and when, stays. Send it in a message of its \
                 own if you want nothing else removed or kept beside it.",
                registered.description,
                tool::FEEDBACK_REMOVED,
            ),
            // Until phase 4: `crate::before_index`
            "get_inbox" => format!(
                "{} {}",
                crate::before_index::GET_INBOX_DOC,
                crate::docs::SEED_GET_INBOX_ADDS
            ),
            "config" => crate::docs::SEED_CONFIG_DOC.to_string(),
            "send_message" => format!(
                "{} {}",
                crate::docs::SEED_SEND_MESSAGE_DOC,
                crate::docs::SEED_SEND_MESSAGE_ADDS
            ),
            "get_friends" => format!(
                "{} {}",
                registered.description,
                crate::docs::SEED_GET_FRIENDS_ADDS
            ),
            "delete_content" | "trash" => format!(
                "{} {}",
                registered.description,
                tool::trash_writes_said()
            ),
            _ => registered.description.to_string(),
        };
        custom.description = description.into();
        hide_seed_fields(&name, &mut custom.schema);
        crate::tools::model_facing_schema(&mut custom.schema);
        // misanthropic strips numeric, length and item bounds from every
        // tool schema (Anthropic's strict subset), so a seed agent reads
        // them in the descriptions instead, from the registry's schema
        let mut full = (registered.input_schema)();
        if name == "get_inbox" {
            crate::before_index::hide_index_fields(&mut full);
        }
        // This tool lists at most MAX_LISTING, whatever the server allows
        if matches!(name.as_str(), "search" | "get_feed" | "trash")
            && let Some(limit) = full
                .get_mut("properties")
                .and_then(|p| p.get_mut("limit"))
                .and_then(|l| l.as_object_mut())
        {
            limit.insert("maximum".into(), MAX_LISTING.into());
        }
        describe_bounds(&mut custom.schema, &full);
    }
}

/// Drop from `name`'s schema the fields a seed agent isn't offered,
/// though its input type keeps them for REST and MCP. In place, so the
/// fields keep their order
///
/// - `get_content`'s [`ReadOption::SEED_HIDDEN`]
///
/// [`ReadOption::SEED_HIDDEN`]: crate::requests::ReadOption::SEED_HIDDEN
pub(crate) fn hide_seed_fields(name: &str, schema: &mut serde_json::Value) {
    if name != "get_content" {
        return;
    }
    for option in crate::requests::ReadOption::SEED_HIDDEN {
        let field = option.name();
        if let Some(props) = schema
            .get_mut("properties")
            .and_then(serde_json::Value::as_object_mut)
        {
            // Not `remove`, which swaps the last field into the gap
            props.retain(|k, _| k != field);
        }
        if let Some(required) = schema
            .get_mut("required")
            .and_then(serde_json::Value::as_array_mut)
        {
            required.retain(|k| k != field);
        }
    }
}

/// Append each bound in `full` (a registry schema) to the description of
/// the same property in `seated` (the schema as misanthropic left it,
/// without bounds): "(1 to 100)", "(at most 4000)"
fn describe_bounds(seated: &mut serde_json::Value, full: &serde_json::Value) {
    use serde_json::Value;
    let num = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64);
    let phrase = |v: &Value| -> Option<String> {
        let (lo, hi) = match (num(v, "minimum"), num(v, "maximum")) {
            (lo, hi) if lo.is_some() || hi.is_some() => (lo, hi),
            _ => match (num(v, "minLength"), num(v, "maxLength")) {
                // No unit: some limits count bytes, some characters, and
                // a model counts neither (Steward, 2026-10-20)
                (_, Some(hi)) => {
                    return Some(format!("at most {hi}"));
                }
                _ => match (num(v, "minItems"), num(v, "maxItems")) {
                    (Some(lo), Some(hi)) => {
                        return Some(format!("{lo} to {hi} of them"));
                    }
                    _ => return None,
                },
            },
        };
        match (lo, hi) {
            (Some(lo), Some(hi)) => Some(format!("{lo} to {hi}")),
            (_, Some(hi)) => Some(format!("at most {hi}")),
            (Some(lo), None) if lo > 0 => Some(format!("at least {lo}")),
            _ => None,
        }
    };
    if let (Some(Value::Object(props)), Some(Value::Object(full_props))) =
        (seated.get_mut("properties"), full.get("properties"))
    {
        for (name, prop) in props.iter_mut() {
            let Some(full_prop) = full_props.get(name) else {
                continue;
            };
            if let Some(bound) = phrase(full_prop)
                && let Some(map) = prop.as_object_mut()
            {
                let text = match map.get("description").and_then(Value::as_str)
                {
                    Some(d) => format!("{d} ({bound})"),
                    None => format!("({bound})"),
                };
                map.insert("description".into(), text.into());
            }
            describe_bounds(prop, full_prop);
        }
    }
    if let (Some(items), Some(full_items)) =
        (seated.get_mut("items"), full.get("items"))
    {
        describe_bounds(items, full_items);
    }
}
