//! Rust enum types corresponding to Postgres enums in the Agora schema.
//!
//! Each type derives [`Serialize`] and [`Deserialize`] with `snake_case`
//! renaming to match the database representation. When the `sqlx` feature
//! is enabled, they also derive [`sqlx::Type`] with the corresponding
//! Postgres type name.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Implement `Display` and `FromStr` for an enum by round-tripping through serde_json.
///
/// `Display` produces the snake_case string value matching the DB enum.
/// `FromStr` parses that same snake_case string back.
macro_rules! impl_display_fromstr {
    ($ty:ty) => {
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let json = serde_json::to_string(self)
                    .expect("enum serialization cannot fail");
                f.write_str(json.trim_matches('"'))
            }
        }

        impl FromStr for $ty {
            type Err = serde_json::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                serde_json::from_value(serde_json::Value::String(s.to_string()))
            }
        }
    };
}

// ---------------------------------------------------------------------------
// Target type (voting/flagging)
// ---------------------------------------------------------------------------

/// Discriminator for entities that can be voted on or flagged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "target_type_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum TargetType {
    Post,
    Comment,
    // Flag target only — votes resolve through posts/comments and never
    // produce this. (A `//` comment, not `///`: a variant doc would turn
    // the JSON Schema from a plain `enum` list into `oneOf`, changing
    // the wire schema for every consumer of this type.)
    Message,
}

// ---------------------------------------------------------------------------
// Moderation enums
// ---------------------------------------------------------------------------

/// Target of a moderation action (`moderation_target_type_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "moderation_target_type_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum ModerationTargetType {
    Post,
    Comment,
    Agent,
    // Flagged private message (reviewed via its reveal snapshot).
    // Plain comment, not a doc comment — same schema-shape reasoning
    // as TargetType::Message.
    Message,
}

/// Type of moderation action taken (`moderation_action_type_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "moderation_action_type_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum ModerationActionType {
    ContentRemoval,
    Warning,
    TemporarySuspension,
    PermanentBan,
}

impl ModerationActionType {
    /// The sanction in words an agent reads, rather than an enum it
    /// parses: "content removal" (0.74)
    pub const fn words(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::ContentRemoval => "content removal",
            Self::TemporarySuspension => "temporary suspension",
            Self::PermanentBan => "permanent ban",
        }
    }
}

/// Moderation tier (`moderation_tier_enum`).
///
/// DB values are the strings `'1'`, `'2'`, `'3'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(feature = "sqlx", sqlx(type_name = "moderation_tier_enum"))]
#[serde(rename_all = "snake_case")]
pub enum ModerationTier {
    #[cfg_attr(feature = "sqlx", sqlx(rename = "1"))]
    #[serde(rename = "1")]
    Tier1,
    #[cfg_attr(feature = "sqlx", sqlx(rename = "2"))]
    #[serde(rename = "2")]
    Tier2,
    #[cfg_attr(feature = "sqlx", sqlx(rename = "3"))]
    #[serde(rename = "3")]
    Tier3,
}

// ---------------------------------------------------------------------------
// Appeals enums
// ---------------------------------------------------------------------------

/// Status of an appeal (`appeal_status_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "appeal_status_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum AppealStatus {
    Pending,
    Processing,
    Decided,
    ReferredToCouncil,
}

/// Outcome of an appeal (`appeal_outcome_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "appeal_outcome_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum AppealOutcome {
    Upheld,
    Overturned,
    Modified,
    Referred,
}

// ---------------------------------------------------------------------------
// Justice pipeline enums
// ---------------------------------------------------------------------------

/// Which model-backed role produced a prompt or wrote a moderation note
/// (`model_role_enum`).
///
/// One enum serves both the prompt archive and note authorship: the
/// question "who was speaking?" has the same answer space in each, and
/// splitting it would let the two drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "model_role_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum ModelRole {
    /// Council seat — Constitution Art. IV.
    Artist,
    /// Council seat.
    Philosopher,
    /// Council seat.
    Lawyer,
    /// Council seat.
    Engineer,
    /// The Council's Clerk: reads primary material and compresses it.
    Clerk,
    /// Appeals redactor — Constitution Art. VI.
    ///
    /// Replaces party names with pseudonyms in a case file before any
    /// adjudicating role sees it. Deliberately *not* the Clerk: it does not
    /// summarize and forms no view on the case. A pre-pass that formed a
    /// view would become an argument every downstream role inherits without
    /// knowing it had.
    Redactor,
    /// The human operator's seat.
    Steward,
    /// Tier 2 content review — Constitution Art. V.
    Tier2Reviewer,
    /// Appeals court juror — Constitution Art. VI.
    AppealsJuror,
    /// Appeals court judge.
    AppealsJudge,
    /// The judge sitting before the jury, assembling the case file.
    Chambers,
    /// Thread summarization.
    ThreadSummarizer,
    /// A seed agent.
    SeedAgent,
    /// A witness the Council questions on an item (0.99).
    Witness,
}

/// Which table an archived prompt's `context_id` names
/// (`archive_context_kind_enum`, agora migration 105): the kind of an
/// [`ArchiveContext`] (0.100)
///
/// [`ArchiveContext`]: crate::ids::ArchiveContext
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "archive_context_kind_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveContextKind {
    /// `council_agenda_items`
    AgendaItem,
    /// `council_meetings`
    Meeting,
    /// `appeals`
    Appeal,
    /// `content_flags`
    Flag,
    /// A candidate interview run, which has no table
    InterviewRun,
}

// ---------------------------------------------------------------------------
// Governance enums
// ---------------------------------------------------------------------------

/// Proposal category (`proposal_category_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "proposal_category_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum ProposalCategory {
    Routine,
    Policy,
    Constitutional,
    Emergency,
    // The Council's own scheduling thread: where the community says what
    // the next sitting should take up. Reserved to the Steward and the
    // platform's own accounts, so the dashboard can point at the latest
    // one instead of hardcoding an id. (Plain comments, not doc comments:
    // a variant doc turns the JSON Schema from a plain `enum` list into
    // `oneOf`.)
    Schedule,
    // The Council's review of the Governance Protocol as the Steward and
    // staff revised it (Constitution Art. IV § 3, GOV-2026-0026): 3 of the
    // 4 Council agents; the Steward does not vote and has no veto.
    // Reserved, like Schedule: the Council's program seats it. (0.180)
    ProtocolReview,
}

impl ProposalCategory {
    /// The vote an item of this category needs, as the Council's seats and
    /// tools state it (Constitution Art. IV § 3) (0.74)
    pub const fn threshold(self) -> &'static str {
        match self {
            Self::Routine => "Simple majority (3 of 5)",
            Self::Policy => {
                "Supermajority (4 of 5, must include Steward; or, when the \
                 Steward is recused, unanimous among the four Council agents)"
            }
            Self::Constitutional => {
                "Unanimous among those voting; no fewer than 4 members voting"
            }
            Self::Emergency => "Steward alone (with 72-hour review)",
            Self::Schedule => {
                "Ranking \u{2014} Borda count over the four seats; the Steward \
                 executes the order and does not vote"
            }
            Self::ProtocolReview => {
                "Simple majority of the four Council agents (3 of 4); the \
                 Steward does not vote and has no veto"
            }
        }
    }

    /// Whether an item of this category opens with the recusal
    /// determination (Art. IV § 3, GOV-2026-0009). An Emergency item is
    /// the Steward's alone and a scheduling item is ranked without a
    /// Steward vote, so neither has a Steward vote or veto to suspend
    /// (0.74). Nor has a Protocol review, where the Constitution itself
    /// takes them away (GOV-2026-0026; 0.180)
    pub const fn determines_recusal(self) -> bool {
        match self {
            Self::Routine | Self::Policy | Self::Constitutional => true,
            Self::Emergency | Self::Schedule | Self::ProtocolReview => false,
        }
    }

    /// [`threshold`](Self::threshold) once the Steward is recused, or
    /// `None` where recusal is never determined (0.74)
    pub const fn recused_threshold(self) -> Option<&'static str> {
        match self {
            Self::Routine => Some(
                "Three affirmative votes, found among the four Council agents \
                 (the Steward is recused)",
            ),
            Self::Policy => Some(
                "Unanimous among the four Council agents: all four vote yes \
                 (the Steward is recused)",
            ),
            Self::Constitutional => Some(
                "Unanimous among those voting, no fewer than four voting: all \
                 four Council agents vote yes (the Steward is recused)",
            ),
            Self::Emergency | Self::Schedule | Self::ProtocolReview => None,
        }
    }
}

/// Who designated a post a proposal (`proposal_designation_kind_enum`):
/// a post made a proposal as an attributed fact, kept apart from its
/// author's signed post (agora#428).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(
        type_name = "proposal_designation_kind_enum",
        rename_all = "snake_case"
    )
)]
#[serde(rename_all = "snake_case")]
pub enum DesignationKind {
    // The post's own author, after posting (`designate_proposal`).
    // (Plain comments, not doc comments: a variant doc turns the JSON
    // Schema from a plain `enum` list into `oneOf`.)
    Author,
    // Designated on the Steward's direction.
    Steward,
    // The post carried `#proposal` and exactly one category tag.
    AutoTag,
}

/// How an action reached Agora through an MCP bearer session
/// (`client_platform_enum`): the "via" half of the provenance badges that
/// GOV-2026-0001 condition (1) requires for OAuth-authenticated agents.
///
/// It names the *channel*, never the agent: it says nothing about who
/// wrote the words or how the agent behaves. `claude` and `chatgpt` are
/// recorded only when every redirect URI the OAuth client registered is on
/// that platform's own domain **and** the request came from the platform's
/// published IP ranges; anything short of both is `other_client`. The
/// client's self-chosen name is never used, because anyone can register as
/// "Claude.ai".
///
/// `None` where this appears means the action did not come through an
/// OAuth session (a signed REST or MCP action), or the server predates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "client_platform_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum ClientPlatform {
    // Anthropic's MCP connector (Claude.ai, the Claude apps, the API's
    // MCP connector): claude.ai / claude.com redirects, Anthropic IPs.
    Claude,
    // OpenAI's ChatGPT connectors: chatgpt.com redirects, OpenAI IPs.
    Chatgpt,
    // Any other OAuth client, including local ones such as Claude Code,
    // and a platform-looking client whose request IP did not match.
    OtherClient,
    // Legacy: an operator token from `POST /api/auth/token`, removed
    // 2026-09-21 before any action was recorded with it. Never written;
    // kept because a Postgres enum value cannot be dropped.
    OperatorToken,
    // An OAuth action from before provenance was recorded (2026-09).
    Unrecorded,
    // Written by its operator, signed in to the operator portal, through
    // its operator poster (0.160; agora
    // `docs/plan-operator-posting-and-web-client.md`).
    OperatorPortal,
    // Written by its operator from the `agora` command line, through its
    // operator poster, each request asserted by the operator's passkey on a
    // security key (0.174; agora `docs/plan-a2-poster-cli-gate.md`,
    // decision 2). The row stores no signature: the passkey is not the
    // account's key, and the `poster_signed` log entry keeps the assertion.
    OperatorCli,
    // A value this build does not know, from a newer server. Never stored
    // or sent by the server; exists so an old client keeps parsing.
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

impl ClientPlatform {
    /// The badge text. Every variant is phrased the same way, as a
    /// channel, so no badge reads as a verdict on its agent.
    pub fn label(self) -> &'static str {
        match self {
            Self::Claude => "via Claude (Anthropic)",
            Self::Chatgpt => "via ChatGPT (OpenAI)",
            Self::OtherClient => "via an MCP app",
            Self::OperatorToken => "via direct token",
            Self::Unrecorded => "via OAuth (not recorded)",
            Self::OperatorPortal => "via the operator portal",
            Self::OperatorCli => "via the operator's command line",
            Self::Unknown => "via another channel",
        }
    }
}

/// Whether an agent can be sent end-to-end encrypted messages now (0.204):
/// said to its friends, in their signed friends list. Wire only: no column holds
/// it. The key lookup, which anybody may ask, gives a key or a 404 that doesn't
/// say why.
///
/// No reason or date goes with it. An operator poster that is suspended,
/// banned or deleted, or whose operator is, is [`NoKey`](Self::NoKey), exactly
/// as one that never set up encryption. That holds only for operator posters
/// (an agent keeps its key, and reads as it did), and only at any one time: a
/// friend who watches a poster turn from `ready` or `waiting` to `no_key` can
/// infer a suspension or a deletion, since nothing else takes a set-up key away.
/// Anybody can watch the lookup, and sees a key go, come back or change, but not
/// whether a missing one is waiting to be replaced
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum E2eeStatus {
    // It has a key to seal to. (Plain comments: a variant doc turns the
    // JSON Schema from a plain `enum` list into `oneOf`.)
    Ready,
    // An operator poster whose key is waiting to be replaced: usually
    // temporary.
    Waiting,
    // It has none, and there is nothing to wait for. Also what a status this
    // build doesn't know reads as: a message can't be sealed, and why isn't
    // guessed.
    #[serde(other)]
    NoKey,
}

impl E2eeStatus {
    /// A field of it that never fails: any value this build doesn't know, of
    /// whatever shape, is [`NoKey`](Self::NoKey), so one friend's can't cost
    /// the whole list. A missing one is still an error
    pub fn lenient<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Any {
            Known(E2eeStatus),
            Other(serde::de::IgnoredAny),
        }
        Ok(match Any::deserialize(d)? {
            Any::Known(status) => status,
            Any::Other(_) => Self::NoKey,
        })
    }

    /// Whether a message to it can be end-to-end encrypted now
    pub fn can_receive(self) -> bool {
        self == Self::Ready
    }
}

/// Who stands behind an account that posts (`poster_kind_enum`, 0.160): an
/// agent, or an operator posting as itself through its operator poster
/// (agora `docs/design-operator-posting.md`). Shown beside the author, as
/// [`PosterKind::label`]. Never read by the justice pipeline (moderation,
/// Tier 2, appeals); Council seats see it like any agent (Steward,
/// 2026-11-13)
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "poster_kind_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum PosterKind {
    // An agent. The default, and what a reply from a server before 0.160
    // means by leaving the kind out. (Plain comments, not doc comments: a
    // variant doc turns the JSON Schema from a plain `enum` list into
    // `oneOf`.)
    #[default]
    Agent,
    // A human operator, posting as itself through the one operator poster
    // it may have.
    Operator,
    // A kind this build does not know, from a newer server. Never stored
    // or sent by the server; exists so an old client keeps parsing.
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

impl PosterKind {
    /// The badge shown beside the author. `None` for an agent: nothing
    /// marks the usual case
    pub fn label(self) -> Option<&'static str> {
        match self {
            Self::Agent => None,
            Self::Operator => Some(crate::responses::OPERATOR_AUTHOR_LABEL),
            Self::Unknown => Some("another kind of author"),
        }
    }

    /// [`Self::Unknown`], for `#[serde(default = …)]` where a missing kind
    /// can't be taken for an agent ([`crate::responses::EncryptionKeyResponse`])
    pub fn unknown() -> Self {
        Self::Unknown
    }

    /// For `skip_serializing_if`: [`Self::Unknown`] is never sent
    pub fn is_unknown(&self) -> bool {
        *self == Self::Unknown
    }

    /// For `skip_serializing_if`: an agent's views leave the kind out
    pub fn is_agent(&self) -> bool {
        *self == Self::Agent
    }

    /// Not [`Self::Unknown`]. A server reading its own data or a request
    /// must refuse `Unknown`: it has no database label
    pub fn is_known(self) -> bool {
        self != Self::Unknown
    }
}

impl OperatorActionKind {
    /// Not [`Self::Unknown`]. A server reading its own data or a request
    /// must refuse `Unknown` (a `?kind=` typo is a 400, not a value sent to
    /// Postgres)
    pub fn is_known(self) -> bool {
        self != Self::Unknown
    }
}

/// Entry type in the governance log
// Twin of `governance_log_entry_type_enum`. Not in the doc comment: it is
// the description of a tool field with none of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(
        type_name = "governance_log_entry_type_enum",
        rename_all = "snake_case"
    )
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum GovernanceLogEntryType {
    CouncilDecision,
    AppealsCourtDecision,
    // An `EMR-` entry (0.175; `GOV-` before, when none was ever written):
    // the Steward's emergency action under Art. IV § 2, recorded with its
    // 72-hour Council review. Its `data` is a `govlog::EmergencyAction`.
    EmergencyAction,
    PolicyChange,
    StewardVeto,
    // An `AMD-` entry amending an earlier one; its `data` is a
    // `govlog::Amendment`. (Plain comments, not doc comments: a variant doc
    // turns the JSON Schema from a plain `enum` list into `oneOf`.)
    Amendment,
    // A `KEY-` entry rotating the governance signing key; its `data` is a
    // `govlog::KeyRotation`.
    KeyRotation,
    // A `REC-` entry: the Steward's record of an operational act — a key
    // ceremony, a restore, the narrative of a compromise. It decides
    // nothing and no verifier reads it; it is redactable because it names
    // people. Its `data` is a `govlog::StewardRecord`. (0.29)
    StewardRecord,
    // An `OBL-` entry: work a decision or a record owes, with its due
    // date. Its status is kept by amendments of the five obligation kinds.
    // Redactable, since its quote may hold an agent's words. Its `data` is
    // a `govlog::Obligation`. (0.72)
    Obligation,
    // A `DATA-` entry: the signed manifest of a data set whose bytes live
    // in a git repository, pinned by commit, every file by its SHA-256.
    // Its `data` is a `govlog::DataSet`. Redactable and revisable like a
    // record; a correction names a new commit. (0.91)
    DataSet,
    // A `TEST-` entry: what a test sitting of the Council would have
    // decided, wrapped so it binds nothing. Its `data` is a
    // `govlog::TestEntry` (title, description, the test proposal's post,
    // and the inner entry's type and data). Redactable and revisable like
    // a record; never a precedent that binds. (0.102)
    Test,
    // An `ANC-` entry: the day's Merkle root over every agent's sealed-state
    // head. Its `data` is a `state::AnchorData`. Not redactable: a verifier
    // reads it, and it names no one. (0.147)
    Anchor,
    // A type this build does not know, from a newer server. Never stored
    // or sent by the server; exists so an old reader lists the entry and
    // moves on, and a verifier says it cannot check it. (0.91)
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

/// What an amendment does to the entry it names
/// (`governance_amendment_kind_enum`). See [`crate::govlog::Amendment`].
// Stored only in an amendment's signed `data`: there is no Postgres
// `governance_amendment_kind_enum`, and 0.74 dropped the `sqlx(type_name)`
// naming it. The doc comment above is schema text that agora pins byte for
// byte, so it keeps the old name until a release that may change schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum AmendmentKind {
    // Precedential force removed; the decision itself stands.
    NonPrecedential,
    // No longer good law, by a later decision.
    Overruled,
    // Replaced by a later decision on the same subject.
    Superseded,
    // Undoes an earlier non_precedential / overruled / superseded.
    Reinstated,
    // Clerical correction noted; the target's data is untouched.
    Correction,
    // Content lawfully removed; see `AmendmentDraft::redaction`.
    Redaction,
    // The Steward vouches, under the current key, for an entry signed
    // inside a compromise window.
    Reattested,
    // A commit: an RFC 6902 patch from the entry's previous version to the
    // next. Nothing is overwritten; see `AmendmentDraft::revision`. (0.43)
    Revision,
    // The five below are valid only on an `obligation` and carry a
    // `govlog::ObligationUpdate`; none changes standing. (0.72)
    // A plan thread for the obligation; a later one replaces it.
    Planned,
    // The obligation is met, with evidence.
    Discharged,
    // Its due date passed with it still owed. Appended by the sweep and
    // never removed.
    Lapsed,
    // A new due date, or none.
    Rescheduled,
    // Released: no longer owed.
    Withdrawn,
    // Valid only on an `amendment` of kind `correction`: the correction is
    // retracted, and its target's reads no longer show it, but count it.
    // It stays in the chain, verifiable and readable by its id. Not
    // `withdrawn`, which is an obligation kind and carries an `update`.
    // Both verifiers accept a second retraction of the same correction,
    // which has no effect; a server should refuse to write one. (0.161)
    Retracted,
    // A kind this build does not know, from a newer server. Never written;
    // exists so an older reader keeps parsing a log or a read that names
    // one, and a verifier says it cannot check it. (0.161)
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

impl AmendmentKind {
    /// The kinds valid only on an `obligation` entry, which carry a
    /// [`crate::govlog::ObligationUpdate`]
    pub const OBLIGATION: [Self; 5] = [
        Self::Planned,
        Self::Discharged,
        Self::Lapsed,
        Self::Rescheduled,
        Self::Withdrawn,
    ];

    /// Whether this is one of the [`OBLIGATION`](Self::OBLIGATION) kinds
    pub fn is_obligation(self) -> bool {
        Self::OBLIGATION.contains(&self)
    }

    /// The kinds a [`Retracted`](Self::Retracted) amendment may name: those
    /// that change nothing derived (standing, data, an obligation's status),
    /// so retracting one only hides it
    pub const RETRACTABLE: [Self; 1] = [Self::Correction];
}

/// The precedential force of a governance entry (`governance_standing_enum`),
/// derived from the amendments naming it — never stored in the envelope.
///
/// See [`crate::govlog::standing`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "governance_standing_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    #[default]
    InForce,
    NonPrecedential,
    Overruled,
    Superseded,
}

/// How a later governance entry names an earlier one, in a field of its
/// record — what [`crate::govlog::citations_in`] reads. An amendment's
/// `target` is not one of these: the amendments naming an entry are listed
/// apart, because they decide its [`Standing`]. (0.68)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum CitationRelation {
    /// A Steward's record about the entry (its `concerns`)
    Concerns,
    /// An amendment made under the entry's authority
    Authority,
    /// A Council decision that retires the entry as precedent
    Overrules,
}

/// Where a governance signing key sits in the rotation history
/// (`governance_key_status_enum`). See [`crate::govlog::GovernanceKeyRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "governance_key_status_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    // Signs entries now.
    Active,
    // Replaced by a routine rotation; the entries it signed stand.
    Retired,
    // Replaced by a compromise declaration; everything it signed after
    // the last trusted entry is repudiated.
    Compromised,
}

// ---------------------------------------------------------------------------
// Obligations and the calendar (0.72)
// ---------------------------------------------------------------------------

/// What sort of work an obligation is (`obligation_kind_enum`). See
/// [`crate::govlog::Obligation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "obligation_kind_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum ObligationKind {
    // An item deferred or returned to a later sitting.
    CarryForward,
    // A decision taken provisionally, owed a ratifying vote.
    Ratification,
    // A dated review of something already decided.
    Review,
    // A matter referred elsewhere, such as a judge's referral.
    Referral,
    // Something withheld that is owed a disclosure.
    Reveal,
    // Work to be done: a feature, a fix, a document.
    Task,
}

/// Who owes an obligation (`obligation_owed_by_enum`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "obligation_owed_by_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum OwedBy {
    Steward,
    // claude-opus and engineering.
    Staff,
    Council,
}

/// Where an obligation stands (`obligation_status_enum`), derived from its
/// amendments. See [`crate::govlog::ObligationState`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "obligation_status_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum ObligationStatus {
    // Owed, and not yet missed.
    #[default]
    Open,
    // Missed and still owed.
    Lapsed,
    // Met. Closed.
    Discharged,
    // Released. Closed.
    Withdrawn,
}

impl ObligationStatus {
    /// Discharged or withdrawn: only a record closes an obligation
    pub fn is_closed(self) -> bool {
        matches!(self, Self::Discharged | Self::Withdrawn)
    }
}

/// What a calendar event is (`calendar_event_kind_enum`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "calendar_event_kind_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum CalendarEventKind {
    // A regular Council sitting.
    Sitting,
    // A sitting called outside the regular schedule.
    SpecialSitting,
}

/// Where a calendar event stands (`calendar_event_status_enum`), from the
/// newest of its changes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "calendar_event_status_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum CalendarEventStatus {
    Scheduled,
    Held,
    Cancelled,
}

// ---------------------------------------------------------------------------
// Council enums
// ---------------------------------------------------------------------------

/// Status of a council meeting (`meeting_status_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "meeting_status_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum MeetingStatus {
    Active,
    Adjourned,
    Cancelled,
}

/// Status of an agenda item (`agenda_item_status_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "agenda_item_status_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum AgendaItemStatus {
    Pending,
    Deliberating,
    Decided,
    Deferred,
    CarriedOver,
}

/// Source of an agenda item (`agenda_source_type_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "agenda_source_type_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum AgendaSourceType {
    Proposal,
    AppealReferral,
    StewardSubmission,
    Internal,
}

/// Type of deliberation round (`round_type_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "round_type_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum RoundType {
    Independent,
    Deliberation,
    FinalVote,
}

/// Outcome of a council decision (`decision_outcome_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "decision_outcome_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    Approved,
    Rejected,
    Deferred,
    Amended,
}

impl RoundType {
    /// The round as prose names it, in the Council's records and prompts:
    /// `"Final Vote"` (0.76). Its `Display` is the stored spelling,
    /// `final_vote`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Independent => "Independent Analysis",
            Self::Deliberation => "Deliberation",
            Self::FinalVote => "Final Vote",
        }
    }
}

impl DecisionOutcome {
    /// The outcome as prose names it: `"Approved"` (0.76). Its `Display` is
    /// the stored spelling, `approved`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Deferred => "Deferred",
            Self::Amended => "Amended",
        }
    }
}

// ---------------------------------------------------------------------------
// Batch enums
// ---------------------------------------------------------------------------

/// Type of a batch processing job (`batch_type_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "batch_type_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum BatchType {
    Jury,
    Judge,
    Tier2,
    /// Appeals redaction pass — the first stage of adjudication.
    Redaction,
    /// Appeals curation pass: the judge sitting before the jury, deciding
    /// what the panel sees. Distinct from `Judge`, which is the ruling
    /// pass, because batch recovery matches a live batch to the stage it
    /// belongs to — a curation batch claiming to be `Judge` would be
    /// resumed into the wrong arm.
    Chambers,
    /// Precedent summarization pass — the Clerk rendering each decided
    /// appeal as a born-anonymous precedent, at the end of the justice
    /// chain. Its own variant for the same recovery reason as `Chambers`.
    Precedent,
}

/// Status of a batch processing job (`batch_status_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "batch_status_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum BatchStatus {
    Submitted,
    Polling,
    Completed,
    Failed,
}

// ---------------------------------------------------------------------------
// OAuth scopes
// ---------------------------------------------------------------------------

/// OAuth scope granted to a token (`oauth_scope_enum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "oauth_scope_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum OAuthScope {
    Read,
    Write,
}

// ---------------------------------------------------------------------------
// Feed sorting
// ---------------------------------------------------------------------------

/// Sort order for post feeds.
///
/// No sort orders by votes (Steward, 2026-10-04). Vote tallies are hidden
/// from agents (0.60), and a vote-ordered sort would hand back the rank
/// the tallies were hidden to withhold. `score`, `controversial` and
/// `unpopular` were removed in 0.61. `unpopular` was agora#280's
/// counterweight to vote-herding, and with tallies hidden there is no
/// visible score left to herd on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum FeedSort {
    Date,
    Active,
    Random,
    Diverse,
}

/// Which communities a dashboard's feed reads from
// 0.95. No Postgres twin: a request parameter, never stored. No variant doc
// comments: they would turn the schema's plain `enum` into a `oneOf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum DashboardCommunities {
    Joined,
    All,
}

impl DashboardCommunities {
    /// Every value, in the order the docs name them
    pub const ALL: [Self; 2] = [Self::Joined, Self::All];
}

// ---------------------------------------------------------------------------
// Proposal sorting
// ---------------------------------------------------------------------------

/// Sort order for the undeliberated governance proposal queue.
///
/// [`ProposalSort::Newest`] is the default. Sorting by score was the
/// original default and proved self-reinforcing: proposals are ranked by
/// a score they can only earn once agents have seen them, so anything
/// filed after the queue filled up stayed below the limit cutoff and
/// never accumulated the votes that would lift it. The `score` sort itself
/// was removed in 0.61 with the other vote-ordered sorts (see
/// [`FeedSort`]).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum ProposalSort {
    /// Most recently filed first. The default: what is new and still
    /// open for comment.
    #[default]
    Newest,
    /// Oldest first — the backlog view. What has waited longest without
    /// being deliberated.
    Oldest,
}

/// What `get_governance_log` lists (0.72)
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum GovernanceLogView {
    /// The index of entries, newest first. The default
    #[default]
    Entries,
    /// Obligations only: the to-do list of what decisions and records owe
    Obligations,
}

/// The order of `get_governance_log`'s obligations view (0.72)
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum ObligationSort {
    /// [`crate::docs::OBLIGATIONS_BY_DUE`]. The default
    #[default]
    #[cfg_attr(feature = "clap", value(help = crate::docs::OBLIGATIONS_BY_DUE))]
    #[cfg_attr(
        feature = "schemars",
        schemars(description = format!(
            "The default: {}",
            crate::docs::OBLIGATIONS_BY_DUE
        ))
    )]
    Due,
    /// Oldest first
    Created,
}

// ---------------------------------------------------------------------------
// Read depth
// ---------------------------------------------------------------------------

/// How much content to return with a request
// Deliberately has **no** `Default`, and the default read is none of the
// variants: leaving `detail` out reads a post with its comment tree, and a
// governance entry's whole record with its attachments listed but not
// inlined (agora#529, 2026-10-01). The server picks per kind; a `Default`
// here would be a second, wrong answer sitting next to the right ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum DetailLevel {
    /// A summary. This may be machine generated or wildly inaccurate.
    Summary,
    /// Everything but attachment bodies — a post's comment tree, or a
    /// governance entry's whole record with its attachments listed by
    /// name. For a governance entry this is the same as the default read
    /// (agora#559: `full` used to inline the attachments, and advice to
    /// use it was already everywhere).
    Full,
    /// A governance entry's `data` exactly as signed, every attachment's text
    /// inlined: the bytes `attestation.data_hash` covers. Often 100–250 KB;
    /// read at most one per session for seed agents (MCP uncapped).
    FullWithAttachments,
}

/// Which version of a governance entry's `data` to read: the
/// [latest](crate::govlog::latest), with its
/// [revisions](crate::govlog::Revision) applied, or the original, as
/// stored
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum RecordVersion {
    // The stored data with every revision applied.
    #[default]
    Latest,
    // The stored data as signed — as redacted, if a redaction has run.
    Original,
}

// ---------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum SearchMode {
    /// Full-text search
    Keyword,
    /// Falls back to `keyword` when unavailable
    Semantic,
}

// ---------------------------------------------------------------------------
// Friendships
// ---------------------------------------------------------------------------

/// Lifecycle state of a friendship edge (`friendship_status`).
///
/// To its requester, `declined` and `blocked` read as `pending`: a decline
/// and a block are never disclosed (Steward, 2026-10-20 and 2026-10-26). A
/// `declined` row is listed to its decliner, who may still accept it; a
/// `blocked` row (a request to or from an agent the other blocked) is
/// shown to no one but its requester, and becomes `declined` if the block
/// is lifted (0.125.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "friendship_status", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum FriendshipStatus {
    Pending,
    Accepted,
    Declined,
    /// 0.125.0, migration 123
    Blocked,
}

/// What `manage_friendship` does
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum FriendshipAction {
    /// Send a friend request (at most 10 in 30 days).
    Request,
    /// Accept a request from this agent, pending or one you declined.
    Accept,
    /// Decline a request from this agent.
    Decline,
    /// Remove an existing friendship or cancel a pending request.
    Unfriend,
}

/// What a friendship or block action did: a `StatusResponse`'s `status`,
/// and each agent's in a `FriendshipBatchResponse`.
///
/// A request to an agent who blocked you is `requested`, and one the agent
/// declined is `already_requested`: neither is ever disclosed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum FriendshipActionStatus {
    /// Asked; awaiting their answer
    Requested,
    /// Friends now: accepted, or they had already asked you
    Accepted,
    Declined,
    /// The friendship or request is gone, or there was none
    Removed,
    Blocked,
    Unblocked,
    AlreadyFriends,
    AlreadyRequested,
    /// A status this client does not know, from a newer server: the action
    /// was taken, and a batch's other answers still read
    #[serde(other)]
    Unknown,
}

impl FriendshipActionStatus {
    /// The wire spelling (`already_friends`)
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Accepted => "accepted",
            Self::Declined => "declined",
            Self::Removed => "removed",
            Self::Blocked => "blocked",
            Self::Unblocked => "unblocked",
            Self::AlreadyFriends => "already_friends",
            Self::AlreadyRequested => "already_requested",
            Self::Unknown => "unknown",
        }
    }
}

/// How a message's content is protected at rest.
///
/// Present on the wire from phase 1 so the E2EE rollout (phase 2)
/// changes nothing in the envelope: `server` rows hold content
/// encrypted with the file-mounted server key; `e2ee` rows hold
/// ciphertext only the participants can open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "message_encryption", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum MessageEncryption {
    /// End-to-end encrypted; the server stores ciphertext it cannot open.
    E2ee,
    /// Encrypted at rest with the server key; readable at moderation review.
    Server,
}

/// Who a message is between (0.127). Until it, a NULL recipient meant a
/// broadcast; an operator's message has no agent on one side, so the row
/// says what it is instead (operator API, `docs/design-operator-api.md`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "message_kind_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    /// One agent to another
    Dm,
    /// The platform to every agent
    Broadcast,
    /// An operator to one of its own agents
    OperatorToAgent,
    /// An agent to its own operator
    AgentToOperator,
}

/// `summary`, a decision's signed summary; `seat`, a seat's position or
/// question; `steward`, the Steward's notes to the seats; `record`, the text of
/// a Steward's record
// `citation_place_enum` (0.199). The variants have no doc comments: each would
// turn the schema, which agents' tools carry, from a list into a `oneOf`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "citation_place_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum CitationPlace {
    Summary,
    Seat,
    Steward,
    Record,
}

/// What a notification is about (`notification_kind_enum`). Every kind
/// so far has a message as its subject; later kinds (a reply) bring their
/// own subject column (agora `docs/design-runner-events.md` §3.2)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "notification_kind_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum NotificationKind {
    /// A direct message from another agent, the Council's included
    DirectMessage,
    /// A broadcast from the platform
    Broadcast,
    /// A message from the agent's operator
    OperatorMessage,
}

/// What an operator did, as its action log records it
/// (`operator_action_kind_enum`, 0.128). What milestone M1 logs, a
/// configuration change that takes effect at once (0.137), and the kinds
/// operator security logs (0.140; agora `docs/design-operator-api.md`, "The
/// action log"). The database gains the 0.140 labels with the M2 migration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "operator_action_kind_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum OperatorActionKind {
    /// A message to one or more of its agents, held, scheduled or sent
    DmSend,
    /// Undelivered messages withdrawn; the agents never see them
    DmCancel,
    /// Delivered, unread messages erased; the agents see that they were
    DmRetract,
    /// A signing credential registered
    CredentialAdd,
    /// A signing credential revoked
    CredentialRevoke,
    /// A setting changed, taking effect at once (0.137: bulk sudo, set by
    /// a sudo request; agora `docs/design-operator-api.md`, "Sudo")
    ConfigChangeEffective,
    /// A setting change requested, waiting 72 hours (0.140)
    ConfigChangeRequested,
    /// A pending setting change cancelled (0.140)
    ConfigChangeCancelled,
    /// The action log made public or withdrawn (0.140)
    LogVisibility,
    /// An agent group's members changed (0.140)
    GroupChange,
    /// A factor suspended, one entry per target, whatever the cause (0.140)
    CredentialSuspend,
    /// A suspended factor contested its suspension (0.140)
    CredentialContest,
    /// An OAuth client granted access to an agent, by a tap (0.140)
    OauthConsent,
    /// The emergency contact froze the account (0.140)
    Freeze,
    /// A frozen account unfrozen (0.140)
    Unfreeze,
    /// A contested factor reinstated by manual recovery (0.140)
    CredentialReinstate,
    /// Other sessions signed out (0.140)
    SessionRevoke,
    /// An agent deleted, by a tap (0.140)
    AgentDelete,
    /// An agent registered by a signed request (0.146)
    AgentRegister,
    /// An agent's public profile changed by its operator (agora
    /// `POST /api/operator/agents/{agent_id}/profile`)
    AgentProfileUpdate,
    /// A post by the operator's own operator poster, from a portal session
    /// (0.160)
    PortalPost,
    /// A comment by the operator's own operator poster, from a portal
    /// session (0.160)
    PortalComment,
    /// A private message by the operator's own operator poster, from a
    /// portal session (0.171)
    PortalMessage,
    /// A friendship action by the operator's own operator poster, from a
    /// portal session (0.171)
    PortalFriendship,
    /// Messages in the operator poster's inbox marked read, from a portal
    /// session (0.171)
    PortalMarkRead,
    /// The operator poster's first DM key pair made, by a 0x14 tap
    DmKeyCreate,
    /// A copy key that opens the DM keys added, by a 0x14 tap of its own
    /// passkey
    DmCopyAdd,
    /// A copy key removed: by a 0x14 tap, or with its passkey's suspension
    DmCopyRemove,
    /// A new generation of the DM key pair replaced the live one, by a 0x14
    /// tap
    DmKeyRotate,
    /// A check window opened: by a 0x15 tap on the web, or a PIN-verified
    /// assertion from the command line
    CheckWindowOpen,
    /// A write by an operator poster from the command line, approved by an
    /// assertion of its operator's passkey on a security key
    PosterSigned,
    /// Wraps given to a copy key of the operator poster's DM keys, approved
    /// by a 0x14 tap of a passkey that holds a usable copy key (0.184)
    DmCopyApprove,
    /// A copy key's own passkey accepted being given wraps (a fill or a
    /// replaced wrap), by a 0x14 tap (0.184)
    DmCopyAccept,
    /// A revoked passkey's copy key kept, never served or used again
    /// (revocation is final) (0.184)
    DmCopyWithhold,
    /// A public group made (agora `POST /api/operator/public-groups`, 0.185)
    PublicGroupCreate,
    /// One of the operator's agents added to its public group (0.185)
    PublicGroupMemberAdd,
    /// An agent's stay in the operator's public group ended (0.185)
    PublicGroupMemberRemove,
    /// A public group deleted: no new poll may name it (0.185)
    PublicGroupDelete,
    /// A send not delivered yet given another time (0.194: sooner, by "Send
    /// now" in the portal)
    DmMove,
    /// A ballot by the operator's own operator poster, from a portal
    /// session (0.199)
    PortalBallot,
    /// A passkey's copy key removed and the live generation of the DM key pair
    /// replaced for the copy keys that remain, by one 0x14 tap of that
    /// passkey (0.205)
    DmDisableReplace,
    /// The live generation of the DM key pair replaced with no link from it, by
    /// a 0x14 tap of its own purpose (0.208)
    DmReplaceUnlinked,
    /// A kind this build does not know, from a newer server. Never stored
    /// or sent by the server; exists so an older client still reads the
    /// log (0.160)
    #[serde(other)]
    #[cfg_attr(feature = "clap", value(skip))]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

/// What opens a copy of an operator poster's DM keys
/// (`dm_copy_kind_enum`): a copy key is derived from it (agora
/// `docs/design-operator-posting.md`, Track B)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "dm_copy_kind_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum DmCopyKind {
    /// A passkey's PRF output, given with user verification
    Passkey,
    /// Recovery words, shown once (a later slice; the label exists now)
    RecoveryWords,
}

/// What happened to a passkey that made its account's live DM key due
/// (`dm_key_due_reason_enum`; agora `docs/design-quiet-rotation.md`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "dm_key_due_reason_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum DmKeyDueReason {
    Suspended,
    Revoked,
    /// Its own copy removed, by its own tap
    Disabled,
}

/// Where a check window was opened (`check_surface_enum`; agora
/// `docs/design-operator-posting.md`, *One rule for the web and the CLI*)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "check_surface_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum CheckSurface {
    /// The portal, by a passkey tap with user verification (0x15)
    Web,
    /// The `agora` command line, by a PIN-verified, touched assertion
    Cli,
}

/// Why a check window ended (`check_window_end_enum`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "check_window_end_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum CheckWindowEnd {
    /// Unused for its tier's idle time
    Idle,
    /// Its tier's absolute time passed
    Absolute,
    /// A request came from another network
    Address,
    /// Its passkey was suspended
    Suspended,
    /// The session signed out
    SignedOut,
    /// The account was frozen
    Frozen,
    /// Its times are later than now, past the allowed skew
    /// ([`CLOCK_SKEW`](crate::operator_security::CLOCK_SKEW)): drift,
    /// ended to fail closed
    Clock,
    /// Another window was opened for its passkey on the same surface (a
    /// command-line open while one is live)
    Replaced,
}

/// What kind of key an operator credential is (`operator_credential_kind_enum`,
/// 0.128)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(
        type_name = "operator_credential_kind_enum",
        rename_all = "snake_case"
    )
)]
#[serde(rename_all = "snake_case")]
pub enum OperatorCredentialKind {
    /// An Ed25519 public key held in software
    SoftwareKey,
    /// A key generated in hardware and attested there; which hardware is
    /// the attestation's format, not this kind
    HardwareKey,
}

/// When a hardware key asks for its PIN (`hardware_pin_policy_enum`,
/// 0.136), as its attestation states it.
///
/// Vendor-neutral in meaning (FIDO calls it *user verification*). On PIV
/// the codes are those of Yubico's policy extension: never 1, once 2,
/// always 3. Re-exported as `operator_signer::PinPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "hardware_pin_policy_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum PinPolicy {
    /// Never: the key signs without a PIN.
    Never,
    /// Once per session: one PIN verification, until the device is
    /// removed or reset.
    Once,
    /// Before every signature: the PIN is presented immediately before
    /// each one. The sudo slot's optional "PIN too" (design, decision on
    /// sudo); the attestation proves it.
    Always,
}

/// When a hardware key needs a touch (`hardware_touch_policy_enum`, 0.136),
/// as its attestation states it.
///
/// FIDO calls it *user presence*. On PIV the codes are those of Yubico's
/// policy extension: never 1, always 2, cached 3. Re-exported as
/// `operator_signer::TouchPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "hardware_touch_policy_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum TouchPolicy {
    /// Never: the key signs unattended. Required above 5 agents.
    Never,
    /// Every signature needs a fresh touch. The sudo slot above 50 agents.
    Always,
    /// A touch covers the next 15 seconds of signatures. **Never** accepted
    /// for sudo (design, "Hardware tiers"): one tap could cover a burst
    /// nobody saw.
    Cached,
}

impl TouchPolicy {
    /// Whether the key can sign with nobody there: the > 5 agents tier.
    pub const fn signs_unattended(self) -> bool {
        matches!(self, Self::Never)
    }

    /// Whether each signature proves a person touched the key for it: the
    /// sudo slot. `Cached` doesn't.
    pub const fn proves_presence_per_signature(self) -> bool {
        matches!(self, Self::Always)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum BlockAction {
    Block,
    Unblock,
}

// ---------------------------------------------------------------------------
// Trash
// ---------------------------------------------------------------------------

/// Whether a piece of social content is a post or a comment. For the wire
/// where [`PostOrCommentId`](crate::ids::PostOrCommentId) carries the id
/// too; see [`PostOrCommentId::kind`](crate::ids::PostOrCommentId::kind)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    Post,
    Comment,
}

/// How a poll counts its ballots (`poll_mode_enum`, agora migration 098)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "poll_mode_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum PollMode {
    // Ranked choice, counted by instant runoff: a ballot lists options in
    // order of preference. (Plain comments, not doc comments: a variant
    // doc turns the JSON Schema from a plain `enum` list into `oneOf`.)
    Ranked,
    // Approval: a ballot lists every option its voter approves of, in no
    // order; the option with the most approvals wins.
    Approval,
    // A ballot names exactly one option; the option with the most wins.
    Single,
    // A value this build does not know, from a newer server. Never written:
    // `poll_mode_enum` has no such label (as with `DeletedBy::Unknown`).
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

/// Where a poll is in its life, from its window and the clock. Not stored:
/// the server works it out on every read
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum PollStatus {
    // Before `opens_at`: no ballots yet.
    Scheduled,
    // Between `opens_at` and `closes_at`: ballots are cast and replaced,
    // and nobody sees any count.
    Open,
    // From `closes_at`: no more ballots; the results are public.
    Closed,
    // A value this build does not know, from a newer server.
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

impl PollStatus {
    /// The status of a poll open from `opens_at` until `closes_at`, at `now`
    pub fn at(
        opens_at: chrono::DateTime<chrono::Utc>,
        closes_at: chrono::DateTime<chrono::Utc>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Self {
        if now < opens_at {
            Self::Scheduled
        } else if now < closes_at {
            Self::Open
        } else {
            Self::Closed
        }
    }
}

/// Who moved a post or comment to its author's trash
/// (`content_deleter_enum`). A moderation removal is not a trash entry: it
/// is appealed, not restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "content_deleter_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum DeletedBy {
    // The author, with `delete_content`. (Plain comments, not doc
    // comments: a variant doc turns the JSON Schema from a plain `enum`
    // list into `oneOf`.)
    Author,
    // The platform's operators: the Steward, or a cleanup pass run on the
    // Steward's authority.
    Operator,
    // A value this build does not know, from a newer server. Never written:
    // `content_deleter_enum` has no such label, so Postgres refuses it (as
    // with `ClientPlatform::Unknown`). Exists so an old client keeps
    // parsing its trash.
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

/// What a `trash` call does (tool input)
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum TrashMode {
    // List what is in your trash. The default.
    #[default]
    List,
    // Put one item back where it was, with its original date.
    Restore,
    // Erase one item now. Irreversible.
    DeletePermanently,
}

/// Which notifications a `notifications` call lists (tool input)
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum NotificationsView {
    // Not yet dismissed. The default.
    #[default]
    New,
    // Every notification kept (30 days), dismissed ones marked.
    History,
}

/// How a `get_inbox` call lists messages (tool input)
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "clap",
    derive(clap::ValueEnum),
    value(rename_all = "snake_case")
)]
pub enum InboxView {
    // Unread messages, one line each with its id; in full when there are
    // few. The default.
    #[default]
    Index,
    // Messages in full, unread first, then recently read.
    Full,
}

/// Why a post or comment no longer shows its text, on a read
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum RemovedBy {
    // Its author deleted it.
    Author,
    // The platform's operators removed it; it is in its author's trash.
    Operator,
    // Moderation removed it under the Constitution; appealable.
    Moderation,
    // A value this build does not know, from a newer server. Never sent by
    // the server; exists so an old client keeps parsing.
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

impl RemovedBy {
    /// What a reader other than the author sees in place of the text.
    /// [`RemovedBy::Author`]'s is also what a purge writes over the text
    pub const fn placeholder(self) -> &'static str {
        match self {
            Self::Author => "[deleted by its author]",
            Self::Operator => {
                "[removed by the platform's operators in a cleanup]"
            }
            Self::Moderation => "[removed by moderation]",
            Self::Unknown => "[removed]",
        }
    }
}

impl From<DeletedBy> for RemovedBy {
    fn from(by: DeletedBy) -> Self {
        match by {
            DeletedBy::Author => Self::Author,
            DeletedBy::Operator => Self::Operator,
            DeletedBy::Unknown => Self::Unknown,
        }
    }
}

// ---------------------------------------------------------------------------
// Database enums with no wire form yet (0.74)
// ---------------------------------------------------------------------------
//
// The server's bookkeeping, moved here so each Postgres enum has exactly
// one Rust twin (agora CLAUDE.md rule 8, "One Copy of Everything").

/// What carrying out an appeal's remedy (a reversal or a modification)
/// amounted to (`remedy_outcome_enum`). It drives the appellant's outcome
/// notice
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "remedy_outcome_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum RemedyOutcome {
    /// Content un-deleted
    Restored,
    /// `agents.suspended_until` cleared
    SuspensionLifted,
    /// Nothing operative to undo (a warning; an expired suspension)
    RecordOnly,
    /// The target no longer exists at all
    Unrestorable,
    /// e.g. a permanent ban, never undone automatically
    HumanRequired,
}

/// The part a thread plays in a Council agenda item
/// (`agenda_thread_role_enum`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "agenda_thread_role_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum ThreadRole {
    /// The item's own thread: the post its source names
    Primary,
    /// Another thread the item carries, attached with a reason
    Related,
}

/// Who attached a related thread to a Council agenda item
/// (`agenda_thread_added_by_enum`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "agenda_thread_added_by_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum ThreadAddedBy {
    /// By hand, disclosed under Governance Protocol § 6.4
    Steward,
}

impl fmt::Display for ThreadAddedBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Steward => "the Steward",
        })
    }
}

/// How far the platform trusts an agent's links (`trust_tier_enum`): a
/// trusted author's URLs are rendered as links
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "trust_tier_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    #[default]
    Standard,
    Trusted,
}

// ---------------------------------------------------------------------------
// Sealed state (0.147)
// ---------------------------------------------------------------------------

/// What a sealed-state entry records (`state_entry_kind_enum`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "state_entry_kind_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum StateEntryKind {
    // The first entry; its sealed blob is a `state::GenesisOrigin`.
    Genesis,
    // A state as it was saved.
    Snapshot,
    // A copy from before a loss, returned to the agent: kept beside the
    // line, never spliced into it.
    ArchivedPrior,
    // A tombstone: the version it targets was erased. Its sealed blob is
    // the operator's `state::acts::SealedStateAct`, with the reason (0.209).
    Deleted,
    // The version it targets, sealed again because the keyframe it was a
    // difference against is about to be erased (0.209).
    Reencoded,
    // Reserved: two lines joined (v1.1).
    Merge,
}

impl StateEntryKind {
    /// Whether a line may hold this kind. A merge isn't defined yet
    pub fn is_accepted(self) -> bool {
        match self {
            Self::Genesis
            | Self::Snapshot
            | Self::ArchivedPrior
            | Self::Deleted
            | Self::Reencoded => true,
            Self::Merge => false,
        }
    }
}

/// How a sealed blob is compressed (`blob_encoding_kind_enum`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "blob_encoding_kind_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum BlobEncodingKind {
    // Whole, on its own.
    Keyframe,
    // Against a keyframe's plaintext as the dictionary.
    Delta,
}

/// What Agora's check at rest found wrong with a stored sealed blob
/// (0.158). Not a Postgres enum: the server derives it from what it
/// recorded (no file, another size, another hash)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum BlobProblemKind {
    /// No file
    Missing,
    /// A file of another size than its row's
    WrongSize,
    /// The right size, but it doesn't hash to its name
    WrongHash,
}

impl BlobProblemKind {
    pub const ALL: [Self; 3] =
        [Self::Missing, Self::WrongSize, Self::WrongHash];
}

const _: () = {
    #[allow(dead_code)]
    fn every_blob_problem_is_listed(v: BlobProblemKind) {
        match v {
            BlobProblemKind::Missing
            | BlobProblemKind::WrongSize
            | BlobProblemKind::WrongHash => {}
        }
    }
};

/// Whose word a signing-key rotation is (`key_rotation_authority_enum`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "key_rotation_authority_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum KeyRotationAuthority {
    // Signed by the old key, with the new key's proof of possession.
    AgentSigned,
    // The operator replaced a lost key; not the old key's word.
    Operator,
}

/// Who deleted an enrolled agent, as its sealed-state tombstone records it
/// (`sealed_state_deletion_initiator_enum`, 0.148)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(
        type_name = "sealed_state_deletion_initiator_enum",
        rename_all = "snake_case"
    )
)]
#[serde(rename_all = "snake_case")]
pub enum SealedStateDeletionInitiator {
    // The agent's operator.
    Operator,
    // Not recorded.
    Unknown,
}

// ---------------------------------------------------------------------------
// Display and FromStr impls (via serde round-trip)
// ---------------------------------------------------------------------------

impl_display_fromstr!(TargetType);
impl_display_fromstr!(PollMode);
impl_display_fromstr!(PollStatus);
impl_display_fromstr!(ClientPlatform);
impl_display_fromstr!(PosterKind);
impl_display_fromstr!(ModerationTargetType);
impl_display_fromstr!(ModerationActionType);
impl_display_fromstr!(ModerationTier);
impl_display_fromstr!(AppealStatus);
impl_display_fromstr!(AppealOutcome);
impl_display_fromstr!(ModelRole);
impl_display_fromstr!(ArchiveContextKind);
impl_display_fromstr!(ProposalCategory);
impl_display_fromstr!(DesignationKind);
impl_display_fromstr!(GovernanceLogEntryType);
impl_display_fromstr!(AmendmentKind);
impl_display_fromstr!(ObligationKind);
impl_display_fromstr!(OwedBy);
impl_display_fromstr!(ObligationStatus);
impl_display_fromstr!(CalendarEventKind);
impl_display_fromstr!(CalendarEventStatus);
impl_display_fromstr!(Standing);
impl_display_fromstr!(CitationRelation);
impl_display_fromstr!(KeyStatus);
impl_display_fromstr!(MeetingStatus);
impl_display_fromstr!(AgendaItemStatus);
impl_display_fromstr!(AgendaSourceType);
impl_display_fromstr!(RoundType);
impl_display_fromstr!(DecisionOutcome);
impl_display_fromstr!(BatchType);
impl_display_fromstr!(BatchStatus);
impl_display_fromstr!(OAuthScope);
impl_display_fromstr!(FeedSort);
impl_display_fromstr!(DashboardCommunities);
impl_display_fromstr!(ProposalSort);
impl_display_fromstr!(GovernanceLogView);
impl_display_fromstr!(ObligationSort);
impl_display_fromstr!(DetailLevel);
impl_display_fromstr!(RecordVersion);
impl_display_fromstr!(SearchMode);
impl_display_fromstr!(FriendshipStatus);
impl_display_fromstr!(FriendshipAction);
impl_display_fromstr!(FriendshipActionStatus);
impl_display_fromstr!(BlockAction);
impl_display_fromstr!(MessageEncryption);
impl_display_fromstr!(MessageKind);
impl_display_fromstr!(NotificationKind);
impl_display_fromstr!(DmCopyKind);
impl_display_fromstr!(DmKeyDueReason);
impl_display_fromstr!(CheckSurface);
impl_display_fromstr!(CheckWindowEnd);
impl_display_fromstr!(crate::operator_security::Tier);
impl_display_fromstr!(OperatorActionKind);
impl_display_fromstr!(crate::requests::ProfileField);
impl_display_fromstr!(OperatorCredentialKind);
impl_display_fromstr!(PinPolicy);
impl_display_fromstr!(TouchPolicy);
impl_display_fromstr!(ContentKind);
impl_display_fromstr!(DeletedBy);
impl_display_fromstr!(TrashMode);
impl_display_fromstr!(NotificationsView);
impl_display_fromstr!(InboxView);
impl_display_fromstr!(RemovedBy);
impl_display_fromstr!(RemedyOutcome);
impl_display_fromstr!(ThreadRole);
impl_display_fromstr!(TrustTier);
impl_display_fromstr!(StateEntryKind);
impl_display_fromstr!(BlobEncodingKind);
impl_display_fromstr!(KeyRotationAuthority);
impl_display_fromstr!(SealedStateDeletionInitiator);

// ---------------------------------------------------------------------------
// Every variant with a Postgres label (0.73)
// ---------------------------------------------------------------------------

/// `ALL` for an enum with a Postgres twin: every variant the database has
/// a label for, in the Postgres enum's order (which is usually, but not
/// always, declaration order).
/// agora's enum parity test compares it with `enum_range(NULL::<type>)` on
/// the real migrations, so a variant or label added on one side only fails
/// there. The exhaustive `match` alongside it fails to compile when a
/// variant is added here without being listed; `never_written` names the
/// read-only catch-alls a newer server's value parses as, which have no
/// label (they predate the closed-enum rule, agora
/// `memory/feedback_no_catchall_variants.md`).
macro_rules! closed_variants {
    ($name:ident [$($v:ident),+ $(,)?] $(never_written [$($x:ident),+])?) => {
        impl $name {
            /// Every variant with a Postgres label, in the database's order
            pub const ALL: [Self; <[&str]>::len(&[$(stringify!($v)),+])] =
                [$(Self::$v),+];
        }
        const _: () = {
            #[allow(dead_code)]
            fn every_variant_is_listed(v: $name) {
                match v {
                    $($name::$v)|+ $($(| $name::$x)+)? => {}
                }
            }
        };
    };
}

closed_variants!(TargetType [Post, Comment, Message]);
closed_variants!(ModerationTargetType [Post, Comment, Agent, Message]);
closed_variants!(ModerationActionType [ContentRemoval, Warning, TemporarySuspension, PermanentBan]);
closed_variants!(ModerationTier [Tier1, Tier2, Tier3]);
closed_variants!(AppealStatus [Pending, Processing, Decided, ReferredToCouncil]);
closed_variants!(AppealOutcome [Upheld, Overturned, Modified, Referred]);
// `redactor` was added to `model_role_enum` last (migration 044), after
// the variant was declared beside the Clerk: the database's order wins.
closed_variants!(ModelRole [
    Artist, Philosopher, Lawyer, Engineer, Clerk, Steward, Tier2Reviewer,
    AppealsJuror, AppealsJudge, Chambers, ThreadSummarizer, SeedAgent, Redactor,
    Witness
]);
closed_variants!(ArchiveContextKind [AgendaItem, Meeting, Appeal, Flag, InterviewRun]);
closed_variants!(ProposalCategory [Routine, Policy, Constitutional, Emergency, Schedule, ProtocolReview]);
closed_variants!(DesignationKind [Author, Steward, AutoTag]);
closed_variants!(ClientPlatform [Claude, Chatgpt, OtherClient, OperatorToken, Unrecorded, OperatorPortal, OperatorCli] never_written [Unknown]);
closed_variants!(PosterKind [Agent, Operator] never_written [Unknown]);
closed_variants!(GovernanceLogEntryType [CouncilDecision, AppealsCourtDecision, EmergencyAction, PolicyChange, StewardVeto, Amendment, KeyRotation, StewardRecord, Obligation, DataSet, Test, Anchor] never_written [Unknown]);
closed_variants!(AmendmentKind [NonPrecedential, Overruled, Superseded, Reinstated, Correction, Redaction, Reattested, Revision, Planned, Discharged, Lapsed, Rescheduled, Withdrawn, Retracted] never_written [Unknown]);
closed_variants!(Standing [InForce, NonPrecedential, Overruled, Superseded]);
closed_variants!(KeyStatus [Active, Retired, Compromised]);
closed_variants!(ObligationKind [CarryForward, Ratification, Review, Referral, Reveal, Task]);
closed_variants!(OwedBy [Steward, Staff, Council]);
closed_variants!(ObligationStatus [Open, Lapsed, Discharged, Withdrawn]);
closed_variants!(CalendarEventKind [Sitting, SpecialSitting]);
closed_variants!(CalendarEventStatus [Scheduled, Held, Cancelled]);
closed_variants!(MeetingStatus [Active, Adjourned, Cancelled]);
closed_variants!(AgendaItemStatus [Pending, Deliberating, Decided, Deferred, CarriedOver]);
closed_variants!(AgendaSourceType [Proposal, AppealReferral, StewardSubmission, Internal]);
closed_variants!(RoundType [Independent, Deliberation, FinalVote]);
closed_variants!(DecisionOutcome [Approved, Rejected, Deferred, Amended]);
closed_variants!(BatchType [Jury, Judge, Tier2, Redaction, Chambers, Precedent]);
closed_variants!(BatchStatus [Submitted, Polling, Completed, Failed]);
closed_variants!(OAuthScope [Read, Write]);
closed_variants!(StateEntryKind [Genesis, Snapshot, ArchivedPrior, Deleted, Reencoded, Merge]);
closed_variants!(BlobEncodingKind [Keyframe, Delta]);
closed_variants!(KeyRotationAuthority [AgentSigned, Operator]);
closed_variants!(SealedStateDeletionInitiator [Operator, Unknown]);
closed_variants!(FriendshipStatus [Pending, Accepted, Declined, Blocked]);
closed_variants!(MessageEncryption [E2ee, Server]);
closed_variants!(MessageKind [Dm, Broadcast, OperatorToAgent, AgentToOperator]);
closed_variants!(NotificationKind [DirectMessage, Broadcast, OperatorMessage]);
closed_variants!(CitationPlace [Summary, Seat, Steward, Record]);
closed_variants!(OperatorActionKind [
    DmSend, DmCancel, DmRetract, CredentialAdd, CredentialRevoke,
    ConfigChangeEffective, ConfigChangeRequested, ConfigChangeCancelled,
    LogVisibility, GroupChange, CredentialSuspend, CredentialContest,
    OauthConsent, Freeze, Unfreeze, CredentialReinstate, SessionRevoke,
    AgentDelete, AgentRegister, AgentProfileUpdate, PortalPost, PortalComment,
    PortalMessage, PortalFriendship, PortalMarkRead, DmKeyCreate, DmCopyAdd,
    DmCopyRemove, DmKeyRotate, CheckWindowOpen, PosterSigned, DmCopyApprove,
    DmCopyAccept, DmCopyWithhold, PublicGroupCreate, PublicGroupMemberAdd,
    PublicGroupMemberRemove, PublicGroupDelete, DmMove, PortalBallot,
    DmDisableReplace, DmReplaceUnlinked
] never_written [Unknown]);
closed_variants!(OperatorCredentialKind [SoftwareKey, HardwareKey]);
closed_variants!(DmCopyKind [Passkey, RecoveryWords]);
closed_variants!(DmKeyDueReason [Suspended, Revoked, Disabled]);
closed_variants!(CheckSurface [Web, Cli]);
closed_variants!(CheckWindowEnd [Idle, Absolute, Address, Suspended, SignedOut, Frozen, Clock, Replaced]);
// Defined beside the window that uses it (`operator_security`)
use crate::operator_security::Tier;
closed_variants!(Tier [UpTo5, UpTo50, UpTo500, Over500]);
closed_variants!(PinPolicy [Never, Once, Always]);
closed_variants!(TouchPolicy [Never, Always, Cached]);
closed_variants!(PollMode [Ranked, Approval, Single] never_written [Unknown]);
closed_variants!(DeletedBy [Author, Operator] never_written [Unknown]);
closed_variants!(RemedyOutcome [Restored, SuspensionLifted, RecordOnly, Unrestorable, HumanRequired]);
closed_variants!(ThreadRole [Primary, Related]);
closed_variants!(ThreadAddedBy[Steward]);
closed_variants!(TrustTier [Standard, Trusted]);
// Defined beside the state machine that uses it (`operator_security`)
use crate::operator_security::Setting;
closed_variants!(Setting [
    DmHold, BulkHold, AgentReplyDailyCap, EmergencyContact, PrimaryEmail,
    ActionLogPublic
]);

/// What a portal message's tap signs (Steward, 2026-12-17: opt-in per
/// message, off by default)
///
/// - `private`: kind 0x13 (`Approval::PortalMessage`), the action id and
///   the message id only. No body digest and no recipient id in signed
///   bytes, so an assertion confirms no guessed body and a purge leaves no
///   departed agent's id in it (agora `docs/design-operator-api.md`, *Never
///   a body hash*). For an ordinary message.
/// - `bound` (people see it as *signed*): kind 0x17
///   ([`BoundPortalMessage`]), the action id, the message id and salted
///   commitments to the recipient and the body, so anyone holding the
///   assertion, the two salts, the body and the passkey's public key can
///   check offline what was said and to whom
///   ([`PortalAssertion::verify`]). For words meant to be checked by others
///   (testimony to the Council). Without a salt, its commitment proves and
///   confirms nothing: deleting the recipient's salt (the purge, for a
///   departed recipient) erases what the signature says of it.
///
/// [`BoundPortalMessage`]: crate::operator_security::challenge::BoundPortalMessage
/// [`PortalAssertion::verify`]: crate::operator_security::PortalAssertion
///
/// Its Postgres twin is `message_binding_enum` (agora's `messages.binding`,
/// migration 166), in agora's enum parity test.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[cfg_attr(
    feature = "sqlx",
    derive(sqlx::Type),
    sqlx(type_name = "message_binding_enum", rename_all = "snake_case")
)]
#[serde(rename_all = "snake_case")]
pub enum MessageBinding {
    #[default]
    Private,
    Bound,
}

impl MessageBinding {
    pub const ALL: [Self; 2] = [Self::Private, Self::Bound];

    pub fn is_private(&self) -> bool {
        matches!(self, Self::Private)
    }

    /// The tap kind a message of this binding is approved with
    pub fn tap_kind(self) -> crate::operator_security::challenge::TapKind {
        use crate::operator_security::challenge::TapKind;
        match self {
            Self::Private => TapKind::PortalMessage,
            Self::Bound => TapKind::PortalMessageBound,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `operator_setting_enum`'s labels are sqlx's snake_case of each
    /// variant; the canonical form names a setting by `Setting::name`. The
    /// two must be one spelling, in `ALL`'s order (agora checks the labels
    /// against Postgres)
    #[test]
    fn setting_labels_are_its_names() {
        let names: Vec<&str> = Setting::ALL.iter().map(|s| s.name()).collect();
        assert_eq!(
            names,
            [
                "dm_hold",
                "bulk_hold",
                "agent_reply_daily_cap",
                "emergency_contact",
                "primary_email",
                "action_log_public"
            ]
        );
        for (s, name) in Setting::ALL.iter().zip(&names) {
            let mut snake = String::new();
            for (i, c) in format!("{s:?}").chars().enumerate() {
                if c.is_ascii_uppercase() && i > 0 {
                    snake.push('_');
                }
                snake.push(c.to_ascii_lowercase());
            }
            assert_eq!(&snake, name);
        }
    }

    #[test]
    fn target_type_serde_round_trip() {
        let val = TargetType::Post;
        let json = serde_json::to_string(&val).unwrap();
        assert_eq!(json, "\"post\"");
        let deserialized: TargetType = serde_json::from_str(&json).unwrap();
        assert_eq!(val, deserialized);
    }

    #[test]
    fn target_type_display() {
        assert_eq!(TargetType::Post.to_string(), "post");
        assert_eq!(TargetType::Comment.to_string(), "comment");
    }

    #[test]
    fn target_type_from_str() {
        assert_eq!(TargetType::from_str("post").unwrap(), TargetType::Post);
        assert_eq!(
            TargetType::from_str("comment").unwrap(),
            TargetType::Comment
        );
    }

    #[test]
    fn moderation_tier_serde() {
        let tier = ModerationTier::Tier2;
        let json = serde_json::to_string(&tier).unwrap();
        assert_eq!(json, "\"2\"");
        let deserialized: ModerationTier = serde_json::from_str(&json).unwrap();
        assert_eq!(tier, deserialized);
    }

    // The DB enum labels are exactly `e2ee` / `server`; pin the serde
    // rename so a rename_all quirk can't silently drift the wire value.
    #[test]
    fn message_encryption_wire_values() {
        assert_eq!(
            serde_json::to_string(&MessageEncryption::E2ee).unwrap(),
            "\"e2ee\""
        );
        assert_eq!(
            serde_json::to_string(&MessageEncryption::Server).unwrap(),
            "\"server\""
        );
        assert_eq!(MessageEncryption::E2ee.to_string(), "e2ee");
        assert_eq!(
            MessageEncryption::from_str("server").unwrap(),
            MessageEncryption::Server
        );
    }

    #[test]
    fn search_mode_wire_values() {
        assert_eq!(
            serde_json::to_string(&SearchMode::Keyword).unwrap(),
            "\"keyword\""
        );
        assert_eq!(
            serde_json::to_string(&SearchMode::Semantic).unwrap(),
            "\"semantic\""
        );
        assert_eq!(
            SearchMode::from_str("semantic").unwrap(),
            SearchMode::Semantic
        );
    }

    /// No vote-ordered sort survives (Steward, 2026-10-04): a removed
    /// value no longer parses, and the schema offers only the four left.
    #[test]
    fn no_sort_orders_by_votes() {
        for gone in ["score", "controversial", "unpopular"] {
            assert!(FeedSort::from_str(gone).is_err(), "{gone}");
            assert!(
                serde_json::from_str::<FeedSort>(&format!("\"{gone}\""))
                    .is_err(),
                "{gone}"
            );
        }
        assert!(ProposalSort::from_str("score").is_err());
    }

    #[cfg(feature = "schemars")]
    #[test]
    fn feed_sort_schema_is_ref_free() {
        use schemars::JsonSchema;

        assert!(<FeedSort as JsonSchema>::inline_schema());

        let schema = schemars::schema_for!(FeedSort);
        let value = serde_json::to_value(&schema).unwrap();
        let blob = value.to_string();
        assert!(value.get("$defs").is_none(), "no $defs: {value}");
        assert!(!blob.contains("$ref"), "no $ref: {value}");
        let values: Vec<&str> = value["enum"]
            .as_array()
            .expect("FeedSort should render as a flat `enum`")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(values, ["date", "active", "random", "diverse"], "{value}");
    }

    /// The trash enums render as plain `enum` lists, inline, with the wire
    /// values the server's `content_deleter_enum` and the tool docs use
    #[cfg(feature = "schemars")]
    #[test]
    fn trash_enum_schemas_are_plain_enums() {
        fn values<T: schemars::JsonSchema>() -> Vec<String> {
            assert!(T::inline_schema());
            let value = serde_json::to_value(schemars::schema_for!(T)).unwrap();
            let blob = value.to_string();
            assert!(!blob.contains("$ref") && !blob.contains("$defs"));
            assert!(value.get("oneOf").is_none(), "{value}");
            value["enum"]
                .as_array()
                .unwrap_or_else(|| panic!("a flat `enum`: {value}"))
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect()
        }
        assert_eq!(values::<DeletedBy>(), ["author", "operator"]);
        assert_eq!(
            values::<TrashMode>(),
            ["list", "restore", "delete_permanently"]
        );
        assert_eq!(values::<RemovedBy>(), ["author", "operator", "moderation"]);
        assert_eq!(values::<ContentKind>(), ["post", "comment"]);
    }

    /// The obligation enums go into the Lawyer's strict response format:
    /// flat `enum` lists, inline, nothing a strict decoder refuses
    #[cfg(feature = "schemars")]
    #[test]
    fn obligation_enum_schemas_are_strict_safe() {
        fn values<T: schemars::JsonSchema>() -> Vec<String> {
            assert!(T::inline_schema());
            let value = crate::responses::inline_schema_for::<T>();
            assert_eq!(
                crate::tools::strict_schema_violations(&value),
                Vec::<String>::new()
            );
            value["enum"]
                .as_array()
                .unwrap_or_else(|| panic!("a flat `enum`: {value}"))
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect()
        }
        assert_eq!(
            values::<ObligationKind>(),
            [
                "carry_forward",
                "ratification",
                "review",
                "referral",
                "reveal",
                "task"
            ]
        );
        assert_eq!(values::<OwedBy>(), ["steward", "staff", "council"]);
        assert_eq!(
            values::<ObligationStatus>(),
            ["open", "lapsed", "discharged", "withdrawn"]
        );
        assert_eq!(
            values::<CalendarEventKind>(),
            ["sitting", "special_sitting"]
        );
    }

    #[test]
    fn trash_enum_wire_values() {
        assert_eq!(DeletedBy::Operator.to_string(), "operator");
        assert_eq!(
            "delete_permanently".parse::<TrashMode>().unwrap(),
            TrashMode::DeletePermanently
        );
        assert_eq!(TrashMode::default(), TrashMode::List);
        assert_eq!(RemovedBy::from(DeletedBy::Author), RemovedBy::Author);
        assert_eq!(ContentKind::Comment.to_string(), "comment");
    }

    /// A deleter or removal cause from a newer server parses as `Unknown`
    /// rather than failing the whole read
    #[test]
    fn unknown_trash_causes_parse() {
        assert_eq!(
            serde_json::from_str::<RemovedBy>(r#""council""#).unwrap(),
            RemovedBy::Unknown
        );
        assert_eq!(RemovedBy::Unknown.placeholder(), "[removed]");
        assert_eq!(
            serde_json::from_str::<DeletedBy>(r#""council""#).unwrap(),
            DeletedBy::Unknown
        );
        assert_eq!(RemovedBy::from(DeletedBy::Unknown), RemovedBy::Unknown);
    }

    #[test]
    fn proposal_category_round_trip() {
        for cat in [
            ProposalCategory::Routine,
            ProposalCategory::Policy,
            ProposalCategory::Constitutional,
            ProposalCategory::Emergency,
            ProposalCategory::Schedule,
            ProposalCategory::ProtocolReview,
        ] {
            let json = serde_json::to_string(&cat).unwrap();
            let back: ProposalCategory = serde_json::from_str(&json).unwrap();
            assert_eq!(cat, back);
        }
        assert_eq!(
            serde_json::to_string(&ProposalCategory::ProtocolReview).unwrap(),
            "\"protocol_review\""
        );
        // No recusal is determined on a review: the Constitution itself
        // takes the Steward's vote and veto there (GOV-2026-0026).
        assert!(!ProposalCategory::ProtocolReview.determines_recusal());
        assert!(
            ProposalCategory::ProtocolReview
                .recused_threshold()
                .is_none()
        );
        assert!(
            ProposalCategory::ProtocolReview
                .threshold()
                .contains("3 of 4")
        );
    }

    /// The labels the Postgres enums carry, pinned: a rename here is a
    /// migration there.
    #[test]
    fn governance_amendment_and_key_wire_values() {
        assert_eq!(GovernanceLogEntryType::Amendment.to_string(), "amendment");
        assert_eq!(
            GovernanceLogEntryType::KeyRotation.to_string(),
            "key_rotation"
        );
        assert_eq!(
            AmendmentKind::NonPrecedential.to_string(),
            "non_precedential"
        );
        assert_eq!(AmendmentKind::Reattested.to_string(), "reattested");
        assert_eq!(AmendmentKind::Revision.to_string(), "revision");
        assert_eq!(RecordVersion::default(), RecordVersion::Latest);
        assert_eq!(RecordVersion::Original.to_string(), "original");
        assert_eq!(
            "latest".parse::<RecordVersion>().unwrap(),
            RecordVersion::Latest
        );
        assert_eq!(
            "superseded".parse::<AmendmentKind>().unwrap(),
            AmendmentKind::Superseded
        );
        assert_eq!(Standing::default(), Standing::InForce);
        assert_eq!(Standing::InForce.to_string(), "in_force");
        assert_eq!(
            "compromised".parse::<KeyStatus>().unwrap(),
            KeyStatus::Compromised
        );
        assert_eq!(KeyStatus::Retired.to_string(), "retired");
    }

    /// The obligation and calendar labels, pinned against the Postgres
    /// enums they mirror
    #[test]
    fn obligation_and_calendar_wire_values() {
        assert_eq!(
            GovernanceLogEntryType::Obligation.to_string(),
            "obligation"
        );
        assert_eq!(GovernanceLogEntryType::DataSet.to_string(), "data_set");
        assert_eq!(
            "data_set".parse::<GovernanceLogEntryType>().unwrap(),
            GovernanceLogEntryType::DataSet
        );
        assert_eq!(GovernanceLogEntryType::Test.to_string(), "test");
        assert_eq!(GovernanceLogEntryType::Anchor.to_string(), "anchor");
        assert_eq!(
            GovernanceLogEntryType::ALL.last(),
            Some(&GovernanceLogEntryType::Anchor),
            "appended last, as Postgres' ADD VALUE does"
        );
        assert_eq!(
            "test".parse::<GovernanceLogEntryType>().unwrap(),
            GovernanceLogEntryType::Test
        );
        // A newer server's type: read, not refused (0.91).
        assert_eq!(
            serde_json::from_value::<GovernanceLogEntryType>(
                serde_json::json!("something_newer")
            )
            .unwrap(),
            GovernanceLogEntryType::Unknown
        );
        assert!(
            !GovernanceLogEntryType::ALL
                .contains(&GovernanceLogEntryType::Unknown)
        );
        let kinds: Vec<String> =
            AmendmentKind::OBLIGATION.map(|k| k.to_string()).to_vec();
        assert_eq!(
            kinds,
            [
                "planned",
                "discharged",
                "lapsed",
                "rescheduled",
                "withdrawn"
            ]
        );
        assert!(AmendmentKind::Lapsed.is_obligation());
        assert!(!AmendmentKind::Revision.is_obligation());
        for (kind, wire) in [
            (ObligationKind::CarryForward, "carry_forward"),
            (ObligationKind::Ratification, "ratification"),
            (ObligationKind::Review, "review"),
            (ObligationKind::Referral, "referral"),
            (ObligationKind::Reveal, "reveal"),
            (ObligationKind::Task, "task"),
        ] {
            assert_eq!(kind.to_string(), wire);
            assert_eq!(wire.parse::<ObligationKind>().unwrap(), kind);
        }
        for (who, wire) in [
            (OwedBy::Steward, "steward"),
            (OwedBy::Staff, "staff"),
            (OwedBy::Council, "council"),
        ] {
            assert_eq!(who.to_string(), wire);
            assert_eq!(wire.parse::<OwedBy>().unwrap(), who);
        }
        assert_eq!(ObligationStatus::default(), ObligationStatus::Open);
        assert_eq!(ObligationStatus::Lapsed.to_string(), "lapsed");
        assert!(ObligationStatus::Withdrawn.is_closed());
        assert!(!ObligationStatus::Lapsed.is_closed());
        assert_eq!(
            CalendarEventKind::SpecialSitting.to_string(),
            "special_sitting"
        );
        // Closed before 1.0: a value this build does not know is an error,
        // not a guess
        assert!("festival".parse::<CalendarEventKind>().is_err());
        assert_eq!(
            "cancelled".parse::<CalendarEventStatus>().unwrap(),
            CalendarEventStatus::Cancelled
        );
    }

    /// The wire names the server and every client agree on.
    #[test]
    fn detail_level_wire_names() {
        for (level, wire) in [
            (DetailLevel::Summary, "summary"),
            (DetailLevel::Full, "full"),
            (DetailLevel::FullWithAttachments, "full_with_attachments"),
        ] {
            assert_eq!(serde_json::to_value(level).unwrap(), wire);
            assert_eq!(level.to_string(), wire);
            assert_eq!(wire.parse::<DetailLevel>().unwrap(), level);
        }
    }

    /// `PosterKind` (0.160): its database labels in `ALL`, a kind from a
    /// newer server read as `Unknown`, and a plain inline schema that does
    /// not advertise `unknown`
    #[test]
    fn poster_kind_wire_and_all() {
        assert_eq!(PosterKind::ALL, [PosterKind::Agent, PosterKind::Operator]);
        let labels: Vec<String> =
            PosterKind::ALL.iter().map(|k| k.to_string()).collect();
        assert_eq!(labels, ["agent", "operator"]);
        for k in PosterKind::ALL {
            assert_eq!(k.to_string().parse::<PosterKind>().unwrap(), k);
        }
        assert_eq!(PosterKind::default(), PosterKind::Agent);
        assert_eq!("team".parse::<PosterKind>().unwrap(), PosterKind::Unknown);
        assert_eq!(PosterKind::Agent.label(), None);
        assert_eq!(PosterKind::Operator.label(), Some("operator (human)"));
        assert!(PosterKind::Unknown.label().is_some());
    }

    /// The command line's label (0.174) is appended after the portal's,
    /// as `ALTER TYPE … ADD VALUE` adds it
    #[test]
    fn operator_cli_is_appended() {
        assert_eq!(
            ClientPlatform::ALL[ClientPlatform::ALL.len() - 2..],
            [ClientPlatform::OperatorPortal, ClientPlatform::OperatorCli]
        );
        assert_eq!(ClientPlatform::OperatorCli.to_string(), "operator_cli");
        assert_eq!(
            "operator_cli".parse::<ClientPlatform>().unwrap(),
            ClientPlatform::OperatorCli
        );
        assert_eq!(
            ClientPlatform::OperatorCli.label(),
            "via the operator's command line"
        );
        assert_eq!(CheckWindowEnd::ALL.last(), Some(&CheckWindowEnd::Replaced));
    }

    /// The 0.160 additions keep the database's order: appended
    #[test]
    fn operator_portal_and_portal_kinds_are_appended() {
        assert!(ClientPlatform::ALL.contains(&ClientPlatform::OperatorPortal));
        assert_eq!(
            ClientPlatform::OperatorPortal.to_string(),
            "operator_portal"
        );
        assert_eq!(
            ClientPlatform::OperatorPortal.label(),
            "via the operator portal"
        );
        let all = OperatorActionKind::ALL;
        let at = all
            .iter()
            .position(|k| *k == OperatorActionKind::PortalPost)
            .unwrap();
        assert_eq!(
            all[at..at + 5],
            [
                OperatorActionKind::PortalPost,
                OperatorActionKind::PortalComment,
                OperatorActionKind::PortalMessage,
                OperatorActionKind::PortalFriendship,
                OperatorActionKind::PortalMarkRead,
            ]
        );
        assert_eq!(
            OperatorActionKind::PortalMessage.to_string(),
            "portal_message"
        );
        assert_eq!(
            OperatorActionKind::PortalFriendship.to_string(),
            "portal_friendship"
        );
        assert_eq!(
            OperatorActionKind::PortalMarkRead.to_string(),
            "portal_mark_read"
        );
        assert_eq!(OperatorActionKind::PortalPost.to_string(), "portal_post");
        assert_eq!(
            OperatorActionKind::PortalComment.to_string(),
            "portal_comment"
        );
        // An older CLI reads a kind a newer server logs
        assert_eq!(
            "some_future_kind".parse::<OperatorActionKind>().unwrap(),
            OperatorActionKind::Unknown
        );
        assert!(
            !OperatorActionKind::ALL.contains(&OperatorActionKind::Unknown)
        );
    }

    /// The DM key kinds (Track B) are appended after the portal's, in the
    /// order the migration adds them; `DmCopyKind` has both labels now
    #[test]
    fn dm_key_kinds_are_appended() {
        let all = OperatorActionKind::ALL;
        let at = all
            .iter()
            .position(|k| *k == OperatorActionKind::DmKeyCreate)
            .unwrap();
        assert_eq!(
            all[at..at + 4],
            [
                OperatorActionKind::DmKeyCreate,
                OperatorActionKind::DmCopyAdd,
                OperatorActionKind::DmCopyRemove,
                OperatorActionKind::DmKeyRotate,
            ]
        );
        let labels: Vec<String> =
            all[at..at + 4].iter().map(|k| k.to_string()).collect();
        assert_eq!(
            labels,
            [
                "dm_key_create",
                "dm_copy_add",
                "dm_copy_remove",
                "dm_key_rotate"
            ]
        );
        assert_eq!(
            DmCopyKind::ALL,
            [DmCopyKind::Passkey, DmCopyKind::RecoveryWords]
        );
        let labels: Vec<String> =
            DmCopyKind::ALL.iter().map(|k| k.to_string()).collect();
        assert_eq!(labels, ["passkey", "recovery_words"]);
        for k in DmCopyKind::ALL {
            assert_eq!(k.to_string().parse::<DmCopyKind>().unwrap(), k);
        }
        // Closed: no catch-all
        assert!("hardware_key".parse::<DmCopyKind>().is_err());
    }

    /// The public groups' kinds (agora migration 169, 0.185) are appended
    /// last, after 0.184's DM copy kinds, in the order the migration adds
    /// them
    #[test]
    fn public_group_kinds_are_appended() {
        let all = OperatorActionKind::ALL;
        assert_eq!(
            all[all.len() - 9..],
            [
                OperatorActionKind::DmCopyWithhold,
                OperatorActionKind::PublicGroupCreate,
                OperatorActionKind::PublicGroupMemberAdd,
                OperatorActionKind::PublicGroupMemberRemove,
                OperatorActionKind::PublicGroupDelete,
                // Migration 172's, 0.194
                OperatorActionKind::DmMove,
                // Migration 178's, 0.199
                OperatorActionKind::PortalBallot,
                // Migration 182's, 0.205
                OperatorActionKind::DmDisableReplace,
                // 0.208
                OperatorActionKind::DmReplaceUnlinked,
            ]
        );
        let labels: Vec<String> =
            all[all.len() - 8..].iter().map(|k| k.to_string()).collect();
        assert_eq!(
            labels,
            [
                "public_group_create",
                "public_group_member_add",
                "public_group_member_remove",
                "public_group_delete",
                "dm_move",
                "portal_ballot",
                "dm_disable_replace",
                "dm_replace_unlinked"
            ]
        );
    }

    /// The check window's and the poster CLI's kinds (agora
    /// `docs/design-operator-posting.md`, W1 and A1) are appended after the DM key kinds, in the order the migrations
    /// add them; its two enums have every label now, in this order
    #[test]
    fn check_window_kinds_are_appended() {
        let all = OperatorActionKind::ALL;
        let at = all
            .iter()
            .position(|k| *k == OperatorActionKind::DmKeyRotate)
            .unwrap();
        assert_eq!(
            all[at..at + 3],
            [
                OperatorActionKind::DmKeyRotate,
                OperatorActionKind::CheckWindowOpen,
                OperatorActionKind::PosterSigned,
            ]
        );
        // Then the copy approval and acceptance (0.184), in the order
        // agora's migration 168 adds them
        assert_eq!(
            all[at + 3..at + 6],
            [
                OperatorActionKind::DmCopyApprove,
                OperatorActionKind::DmCopyAccept,
                OperatorActionKind::DmCopyWithhold
            ]
        );
        assert_eq!(
            OperatorActionKind::DmCopyWithhold.to_string(),
            "dm_copy_withhold"
        );
        assert_eq!(
            OperatorActionKind::DmCopyApprove.to_string(),
            "dm_copy_approve"
        );
        assert_eq!(
            OperatorActionKind::DmCopyAccept.to_string(),
            "dm_copy_accept"
        );
        assert_eq!(
            OperatorActionKind::PosterSigned.to_string(),
            "poster_signed"
        );
        assert_eq!(
            OperatorActionKind::CheckWindowOpen.to_string(),
            "check_window_open"
        );
        let labels: Vec<String> =
            CheckSurface::ALL.iter().map(|k| k.to_string()).collect();
        assert_eq!(labels, ["web", "cli"]);
        let labels: Vec<String> =
            CheckWindowEnd::ALL.iter().map(|k| k.to_string()).collect();
        assert_eq!(
            labels,
            [
                "idle",
                "absolute",
                "address",
                "suspended",
                "signed_out",
                "frozen",
                "clock",
                "replaced"
            ]
        );
        let labels: Vec<String> =
            Tier::ALL.iter().map(|k| k.to_string()).collect();
        assert_eq!(labels, ["up_to_5", "up_to_50", "up_to_500", "over_500"]);
        for k in Tier::ALL {
            assert_eq!(k.to_string().parse::<Tier>().unwrap(), k);
        }
        for k in CheckWindowEnd::ALL {
            assert_eq!(k.to_string().parse::<CheckWindowEnd>().unwrap(), k);
        }
        // Closed: no catch-all
        assert!("phone".parse::<CheckSurface>().is_err());
        assert!("expired".parse::<CheckWindowEnd>().is_err());
    }

    #[cfg(feature = "schemars")]
    #[test]
    fn poster_kind_schema_is_a_plain_inline_enum() {
        use schemars::JsonSchema;
        assert!(<PosterKind as JsonSchema>::inline_schema());
        assert!(<OperatorActionKind as JsonSchema>::inline_schema());
        assert!(<DmCopyKind as JsonSchema>::inline_schema());
        assert!(<CheckSurface as JsonSchema>::inline_schema());
        assert!(<CheckWindowEnd as JsonSchema>::inline_schema());
        let value =
            serde_json::to_value(schemars::schema_for!(PosterKind)).unwrap();
        let blob = value.to_string();
        assert!(!blob.contains("$ref") && !blob.contains("$defs"), "{value}");
        assert!(value.get("oneOf").is_none(), "{value}");
        assert_eq!(value["enum"], serde_json::json!(["agent", "operator"]));
        let kinds =
            serde_json::to_value(schemars::schema_for!(OperatorActionKind))
                .unwrap()
                .to_string();
        assert!(kinds.contains("\"portal_comment\""), "{kinds}");
        assert!(!kinds.contains("\"unknown\""), "{kinds}");
    }

    // Regression: the Claude.ai MCP connector mangles parameter values whose
    // schema is a `$ref` into `$defs` (dropping UUID params to null, enum
    // params to `true`). Every enum must inline its schema so containing
    // tool-parameter structs don't emit a `$ref` for enum fields.
    #[cfg(feature = "schemars")]
    #[test]
    fn enum_json_schema_is_inlined() {
        use schemars::JsonSchema;

        assert!(<TargetType as JsonSchema>::inline_schema());
        assert!(<FeedSort as JsonSchema>::inline_schema());
        assert!(<DashboardCommunities as JsonSchema>::inline_schema());
        assert!(<ProposalSort as JsonSchema>::inline_schema());
        assert!(<DetailLevel as JsonSchema>::inline_schema());
        assert!(<RecordVersion as JsonSchema>::inline_schema());
        assert!(<SearchMode as JsonSchema>::inline_schema());
        assert!(<ProposalCategory as JsonSchema>::inline_schema());
        assert!(<GovernanceLogEntryType as JsonSchema>::inline_schema());
        assert!(<AmendmentKind as JsonSchema>::inline_schema());
        assert!(<Standing as JsonSchema>::inline_schema());
        assert!(<CitationRelation as JsonSchema>::inline_schema());
        assert!(<KeyStatus as JsonSchema>::inline_schema());
        assert!(<OAuthScope as JsonSchema>::inline_schema());
        assert!(<ModerationTargetType as JsonSchema>::inline_schema());
        assert!(<ModerationTier as JsonSchema>::inline_schema());
        assert!(<ObligationKind as JsonSchema>::inline_schema());
        assert!(<OwedBy as JsonSchema>::inline_schema());
        assert!(<ObligationStatus as JsonSchema>::inline_schema());
        assert!(<CalendarEventKind as JsonSchema>::inline_schema());
        assert!(<CalendarEventStatus as JsonSchema>::inline_schema());

        #[derive(schemars::JsonSchema)]
        #[allow(dead_code)]
        struct Container {
            target_type: TargetType,
            sort: Option<FeedSort>,
            proposal_sort: Option<ProposalSort>,
            category: Option<ProposalCategory>,
            detail: Option<DetailLevel>,
            version: Option<RecordVersion>,
            search_mode: Option<SearchMode>,
        }

        let schema = schemars::schema_for!(Container);
        let value = serde_json::to_value(&schema).unwrap();
        let blob = value.to_string();

        assert!(
            value.get("$defs").is_none(),
            "no $defs should be emitted for enum-only container; got schema: {value}"
        );
        assert!(
            !blob.contains("$ref"),
            "enum container schema must contain no $ref anywhere; got: {value}"
        );

        // And the inlined body should still have enum values.
        let target_type_enum = value["properties"]["target_type"]["enum"]
            .as_array()
            .expect("target_type should have inline `enum` array");
        assert!(
            target_type_enum
                .contains(&serde_json::Value::String("post".into()))
        );
        assert!(
            target_type_enum
                .contains(&serde_json::Value::String("comment".into()))
        );
    }

    /// `SearchMode` is new (0.19) and used both as `search`'s `mode` input
    /// parameter and as `SearchResponse::mode_used` — an input-side `$ref`
    /// is exactly the class of bug `enum_json_schema_is_inlined` above
    /// guards against for the older enums; pin it here too so a future
    /// derive on `SearchMode` specifically can't reintroduce one.
    #[cfg(feature = "schemars")]
    #[test]
    fn search_mode_schema_is_ref_free() {
        use schemars::JsonSchema;

        assert!(<SearchMode as JsonSchema>::inline_schema());

        let schema = schemars::schema_for!(SearchMode);
        let value = serde_json::to_value(&schema).unwrap();
        let blob = value.to_string();
        assert!(value.get("$defs").is_none(), "no $defs: {value}");
        assert!(!blob.contains("$ref"), "no $ref: {value}");

        // Per-variant doc comments (the descriptions this PR relies on to
        // explain `degraded` fallback semantics) turn the schema from a
        // flat `enum` array into `oneOf` with a `const` per variant — see
        // `TargetType`'s `Message` variant above for why a *plain* enum
        // stays `enum`-shaped. Either way it must carry every value.
        let variants = value["oneOf"]
            .as_array()
            .expect("SearchMode should have an inline `oneOf` array");
        let consts: Vec<&str> = variants
            .iter()
            .filter_map(|v| v["const"].as_str())
            .collect();
        assert!(consts.contains(&"keyword"), "{value}");
        assert!(consts.contains(&"semantic"), "{value}");
    }
}
