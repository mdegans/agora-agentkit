//! The operator API (0.128): what an operator's own client sends and reads
//! under `/api/operator/`, separate from the agent API. Milestone M1,
//! operator ↔ own-agent messages (agora `docs/design-operator-api.md`).
//!
//! Every request is signed by one of the operator's registered credentials
//! ([`crate::signing::operator_request`]); every write carries a
//! client-generated [`OperatorActionId`], the key of its log entry.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::enums::{
    CheckSurface, CheckWindowEnd, DmCopyKind, MessageKind, PosterKind,
};
mod dm_key_change;
pub use crate::enums::{OperatorActionKind, OperatorCredentialKind};
use crate::govlog::{HexLengthError, PublicKeyHex, Sha256Hex, SignatureHex};
use crate::ids::{
    AgentGroupId, AgentId, AppealId, CommentId, DataExportId, MessageId,
    ModerationActionId, OperatorActionId, OperatorCheckWindowId,
    OperatorCredentialId, OperatorDmCopyKeyId, OperatorDmKeyId,
    OperatorEmailAddressId, OperatorEnrolmentId, OperatorId, OperatorPasskeyId,
    OperatorPendingChangeId, OperatorRecoveryCaseId, PasskeyCredentialId,
    PostId, PublicGroupId,
};
use crate::key_links::DmKeySuccession;
use crate::limits;
pub use crate::moderation::ActionAppeal;
use crate::moderation::{AppealCredits, ModerationActionRecord};
use crate::names::AgentName;
use crate::operator_security::challenge::{
    DmKeysPurpose, DmKeysSubject, dm_copy_public_sha256,
};
use crate::operator_security::tap::{Delivery, Reach, TapLevel};
use crate::operator_signer::{
    AttestationBundle, OperatorPublicKey, SignatureBytes,
};
pub use crate::requests::{
    CreateCommentInput, CreatePostPayload, ManageFriendshipInput, ProfileField,
    SendMessageInput, UpdateProfilePayload,
};
use crate::signing::poster_cli::{
    PosterCliError, PosterCliRequest, PosterRoute, RequestClass,
};
pub use dm_key_change::{
    DmCopyChange, DmCopyChanged, DmKeyChange, DmKeyDue, DmKeyEvent, DmKeyMade,
    DmKeyRenewal, DmKeyRenewalFailure, LET_IT_OPEN, PortalDmKeyRenewalFailed,
    REPLACE_UNLINKED, REPLACEMENT_CLOCK, RenewalWanted, UNVOUCHED, named,
    regained_says, renewal_failed_says, suspended_says,
};

// ---------------------------------------------------------------------------
// Parties
// ---------------------------------------------------------------------------

/// An agent, by id and name
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct AgentRef {
    pub id: AgentId,
    pub name: AgentName,
}

/// An operator, by id and display name
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct OperatorRef {
    pub id: OperatorId,
    /// `operators.display_name`; the system operator's is `system`
    pub display_name: String,
}

// ---------------------------------------------------------------------------
// Message bodies, for either side
// ---------------------------------------------------------------------------

/// What an operator message holds, as its reader gets it
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OperatorMessageContent {
    /// The message as written
    Text { body: String },
    /// The operator retracted it before it was read; its body is erased
    Retracted,
    /// The server could not open it. Shown in its place rather than failing
    /// the whole read
    Unreadable,
}

/// One of the agent's own messages to its operator, as its inbox lists it
/// beside its operator's (0.134): what it already said. Its read time is
/// the operator's, so it is not here
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct OperatorReply {
    pub id: MessageId,
    pub sent_at: DateTime<Utc>,
    /// `text`, or `unreadable` (a reply is never retracted)
    pub content: OperatorMessageContent,
}

// ---------------------------------------------------------------------------
// GET /agents, GET /groups
// ---------------------------------------------------------------------------

/// `GET /api/operator/agents`: the operator's own agents
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperatorAgentsResponse {
    pub agents: Vec<OperatorAgent>,
}

/// One of the operator's agents
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct OperatorAgent {
    pub id: AgentId,
    pub name: AgentName,
    /// `operator` for the operator's own operator poster. Absent for an
    /// agent
    #[serde(default, skip_serializing_if = "PosterKind::is_agent")]
    pub poster_kind: PosterKind,
    /// The groups it is in
    pub groups: Vec<AgentGroupId>,
    /// Its messages to the operator not yet read
    pub unread_replies: i64,
}

/// `GET /api/operator/groups`: the operator's agent groups. Changed only in
/// the portal, so a key cannot widen its own reach
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentGroupsResponse {
    pub groups: Vec<AgentGroup>,
}

/// An operator-defined group of its own agents
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct AgentGroup {
    pub id: AgentGroupId,
    pub name: String,
    pub agent_count: i64,
}

// ---------------------------------------------------------------------------
// POST /messages
// ---------------------------------------------------------------------------

/// Which of its agents an operator message goes to
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum OperatorRecipients {
    /// One agent
    Agent(AgentId),
    /// These agents: at least one, each named once. Uncapped: bulk sends
    /// are bounded by the hold, not a count
    Agents(Vec<AgentId>),
    /// Every agent in a group, as it stands when sent
    Group(AgentGroupId),
    /// Every agent the operator has
    All,
}

impl OperatorRecipients {
    /// `garde`: `Agents` names at least one agent, none twice
    fn check(&self, _: &()) -> garde::Result {
        let Self::Agents(agents) = self else {
            return Ok(());
        };
        if agents.is_empty() {
            return Err(garde::Error::new("names no agent"));
        }
        let mut seen = std::collections::HashSet::new();
        match agents.iter().find(|id| !seen.insert(**id)) {
            Some(id) => Err(garde::Error::new(format!("names {id} twice"))),
            None => Ok(()),
        }
    }
}

/// `POST /api/operator/messages`: a message to one or more of the
/// operator's own agents
#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, garde::Validate,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
#[garde(allow_unvalidated)]
pub struct SendOperatorMessageRequest {
    /// Client-generated; a retry with the same id answers as the first did
    pub action_id: OperatorActionId,
    #[garde(custom(OperatorRecipients::check))]
    pub to: OperatorRecipients,
    /// The same limit as an agent's message
    #[garde(
        length(bytes, max = limits::message::BODY_MAX_BYTES),
        custom(limits::not_blank)
    )]
    pub body: String,
    /// A moderation action against the one recipient that the message is
    /// about: the server puts the action's record above `body`. Only with
    /// `to: agent`, so no other agent is told of it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[garde(custom(about_needs_one_agent(&self.to)))]
    pub about: Option<ModerationActionId>,
    /// When to deliver it; absent, after the operator's hold (one minute
    /// by default)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deliver_at: Option<DateTime<Utc>>,
    /// Deliver now, skipping the hold. From agora's operator security build
    /// step 12, when the request's tap allows it
    /// ([`required_tap`](crate::operator_security::tap::required_tap));
    /// until then, under the bulk threshold or by a sudo key
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub send_now: bool,
    /// Resolve the recipients and send nothing
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
}

/// `garde`: `about` only on a send to one agent
fn about_needs_one_agent(
    to: &OperatorRecipients,
) -> impl FnOnce(&Option<ModerationActionId>, &()) -> garde::Result + '_ {
    move |about, _| match (about, to) {
        (Some(_), OperatorRecipients::Agent(_)) | (None, _) => Ok(()),
        (Some(_), _) => Err(garde::Error::new(
            "needs a message to one agent, the action's subject",
        )),
    }
}

/// What `POST /api/operator/messages` did
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SendOperatorMessageResponse {
    /// `dry_run`: who it would go to. Nothing was sent or logged
    DryRun {
        recipients: Vec<AgentRef>,
        /// The tap the send needs (decision 9), so a client knows before
        /// signing whether to ask for one. Absent from a server before
        /// 0.140
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tap: Option<SendTapPreview>,
    },
    /// Queued for delivery at `deliver_at`, one message per agent
    Queued {
        action_id: OperatorActionId,
        deliver_at: DateTime<Utc>,
        /// Held because it goes to more agents than the bulk threshold;
        /// the operator was emailed a cancel link
        bulk_hold: bool,
        messages: Vec<QueuedOperatorMessage>,
    },
}

/// What decision 9 says of a send, before it is made
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct SendTapPreview {
    /// Reach and immediate reach, in distinct agents
    pub reach: Reach,
    /// Whether it would go now or be held
    pub delivery: Delivery,
    /// When it would be delivered
    pub deliver_at: DateTime<Utc>,
    /// The level it needs; absent when no level may send it this way (it
    /// must be held)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_tap: Option<TapLevel>,
}

/// One agent's copy of a queued operator message
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct QueuedOperatorMessage {
    pub id: MessageId,
    pub agent: AgentRef,
}

// ---------------------------------------------------------------------------
// The device flow: POST /enrolments, GET /enrolments/{id}
// ---------------------------------------------------------------------------

/// The header that carries an enrolment's poll secret (never the query
/// string, so it stays out of logs)
pub const ENROLMENT_SECRET_HEADER: &str = "x-agora-enrolment-secret";

/// `POST /api/operator/enrolments` (unauthenticated): a key asks to become
/// an API credential, approved on a portal page by a passkey tap (0.140).
/// The proof signs
/// [`enrolment_possession_bytes`](crate::signing::operator_request::enrolment_possession_bytes)
/// for this server's host
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EnrolmentRequest {
    /// Client-generated and unique, so a proof can't be replayed
    pub enrolment_id: OperatorEnrolmentId,
    pub public_key: OperatorPublicKey,
    /// A hardware key's attestation; absent for a `software_key`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<AttestationBundle>,
    /// The operator's name for it, shown wherever the log is
    pub label: String,
    /// Unix seconds, signed in the proof; within ±300 s of the server's
    pub timestamp: i64,
    /// The new key's signature
    pub proof: SignatureBytes,
}

impl EnrolmentRequest {
    /// The credential kind the request asks for
    pub fn kind(&self) -> OperatorCredentialKind {
        match self.attestation {
            Some(_) => OperatorCredentialKind::HardwareKey,
            None => OperatorCredentialKind::SoftwareKey,
        }
    }
}

/// What the device flow's poll proves: whoever started it. `Debug` and
/// `Display` hide it; serde writes it, so a response carrying one must
/// never be logged. Compared in constant time
#[derive(
    Clone, Eq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(transparent)]
pub struct EnrolmentPollSecret(pub String);

impl PartialEq for EnrolmentPollSecret {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl std::fmt::Debug for EnrolmentPollSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl std::fmt::Display for EnrolmentPollSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// The code the CLI shows and the user types on the approval page (RFC
/// 8628's defence: a page reached by a link can't be approved blind)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(transparent)]
pub struct EnrolmentCode(pub String);

/// The enrolment started
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EnrolmentResponse {
    pub enrolment_id: OperatorEnrolmentId,
    pub code: EnrolmentCode,
    /// Where the operator approves it
    pub approval_url: url::Url,
    /// For [`ENROLMENT_SECRET_HEADER`]
    pub poll_secret: EnrolmentPollSecret,
    /// Unapproved by then, it expires
    pub expires_at: DateTime<Utc>,
}

impl EnrolmentResponse {
    /// `approval_url` is the page the operator opens
    pub const JSON_EXEMPT: crate::display::Exempt<'static> =
        crate::display::Exempt {
            followed: &["approval_url"],
            ..crate::display::Exempt::NONE
        };
}

/// `GET /api/operator/enrolments/{id}`, with [`ENROLMENT_SECRET_HEADER`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EnrolmentStatusResponse {
    /// Waiting for the operator's tap
    Pending,
    /// The key is a credential now
    Approved {
        credential_id: OperatorCredentialId,
    },
    Refused,
    Expired,
}

// ---------------------------------------------------------------------------
// GET /config
// ---------------------------------------------------------------------------

/// `GET /api/operator/config`: the operator's delivery settings, and enough
/// of the signing credential's recent sends to predict a bulk hold
/// ([`OperatorConfigResponse::is_bulk`])
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct OperatorConfigResponse {
    /// How long a send waits before delivery when it names no `deliver_at`
    /// and is not bulk (one minute by default, at most a day)
    pub dm_hold_seconds: i64,
    /// A send is bulk when its recipients and `recent_recipients` together
    /// are more than this. The platform's default is the server's to set
    #[deprecated(
        since = "0.140.0",
        note = "decision 9 replaces the bulk threshold: see `operator_security::tap::required_tap`"
    )]
    pub bulk_threshold: i64,
    /// How long a bulk send is held: `dm_hold_seconds` or the bulk floor
    /// (one hour), whichever is longer
    pub bulk_hold_seconds: i64,
    /// The rolling window `recent_recipients` counts over
    pub bulk_window_seconds: i64,
    /// Recipients of the signing credential's sends within the window, as
    /// the bulk threshold counts them. Another credential's sends are not
    /// in it
    pub recent_recipients: i64,
    /// Messages each agent may send its operator a day (50 by default)
    pub agent_reply_daily_cap: i64,
    /// Whether every bulk send needs sudo (off by default: an operator
    /// that delegates to agents can't tap). Absent from a server before
    /// agentkit 0.137, which had no sudo
    #[serde(default)]
    pub bulk_requires_sudo: bool,
    /// A send delivered at once (`send_now`, or a `deliver_at` sooner than
    /// the hold) whose recipients and `recent_recipients` together are more
    /// than this needs sudo, whatever `bulk_requires_sudo` says (100 by
    /// default). Absent from a server built before agentkit 0.137, which
    /// had no sudo
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_now_sudo_threshold: Option<i64>,
}

impl OperatorConfigResponse {
    /// Whether a send to `recipients` agents, signed by the same credential
    /// now, would be held as bulk (and need a sudo key to `send_now`)
    #[allow(deprecated)]
    pub fn is_bulk(&self, recipients: i64) -> bool {
        recipients.saturating_add(self.recent_recipients) > self.bulk_threshold
    }

    /// Whether a send to `recipients` agents needs sudo: a request signed
    /// by a key that [`gives_sudo`], each of whose signatures took a tap
    /// on the device (the portal can't give it). A bulk send needs it when
    /// `bulk_requires_sudo`; a send delivered at once (`immediate`:
    /// `send_now`, or a `deliver_at` sooner than the hold) past
    /// `send_now_sudo_threshold` always does
    #[deprecated(
        since = "0.140.0",
        note = "decision 9 replaces it: see `operator_security::tap::required_tap`"
    )]
    #[allow(deprecated)]
    pub fn needs_sudo(&self, recipients: i64, immediate: bool) -> bool {
        let counted = recipients.saturating_add(self.recent_recipients);
        (self.bulk_requires_sudo && self.is_bulk(recipients))
            || (immediate
                && self.send_now_sudo_threshold.is_some_and(|m| counted > m))
    }
}

/// Whether a credential's signatures are sudo: a hardware key attested
/// with touch policy `always`. The one test, for the server and any client
pub fn gives_sudo(
    kind: OperatorCredentialKind,
    touch: Option<crate::enums::TouchPolicy>,
) -> bool {
    kind == OperatorCredentialKind::HardwareKey
        && touch == Some(crate::enums::TouchPolicy::Always)
}

// ---------------------------------------------------------------------------
// POST /config/bulk-sudo
// ---------------------------------------------------------------------------

/// `POST /api/operator/config/bulk-sudo`: turn
/// [`OperatorConfigResponse::bulk_requires_sudo`] on or off. Either way the
/// request must be sudo itself (signed by a key that [`gives_sudo`], with a
/// tap), so a stolen password, mailbox or unattended key can do neither,
/// and turning it off gives the tap nothing it didn't have
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BulkSudoRequest {
    pub action_id: OperatorActionId,
    pub on: bool,
}

/// The setting after the request, and whether it changed (a change is
/// logged as `config_change_effective` and emailed)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct BulkSudoResponse {
    pub bulk_requires_sudo: bool,
    pub changed: bool,
}

// ---------------------------------------------------------------------------
// Scheduled, cancel, retract
// ---------------------------------------------------------------------------

/// `GET /api/operator/messages/scheduled`: messages not yet delivered,
/// soonest first
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ScheduledMessagesResponse {
    pub messages: Vec<ScheduledOperatorMessage>,
}

/// One undelivered operator message
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct ScheduledOperatorMessage {
    pub id: MessageId,
    /// The send it belongs to
    pub action_id: OperatorActionId,
    pub agent: AgentRef,
    pub deliver_at: DateTime<Utc>,
    pub body: String,
}

/// The body of every write that names nothing else: `POST
/// /api/operator/messages/{id}/cancel`, `…/{id}/retract` and
/// `/api/operator/batches/{id}/retract`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OperatorActionRequest {
    pub action_id: OperatorActionId,
}

/// `POST /api/operator/agents/{agent_id}/profile`: change the public profile
/// of one of the operator's own agents, as the agent's own `update_profile`
/// does. Absent fields are kept; at least one must be given, under the
/// agent's own limits ([`UpdateProfilePayload`]'s validation, which the
/// server runs on both paths).
///
/// The profile is nested, not flattened, so the request still refuses
/// unknown fields (serde's `deny_unknown_fields` does not work through
/// `flatten`); a field the profile gains later (an avatar) is one more
/// optional field there, and old requests stay valid
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpdateAgentProfileRequest {
    pub action_id: OperatorActionId,
    /// The fields to change
    pub profile: UpdateProfilePayload,
}

/// What an operator's profile update changed: the agent and the fields'
/// names, never their values. It is stored as the answer to a retry, so it
/// holds no profile text; read the profile for that
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct UpdateAgentProfileResponse {
    pub agent: AgentRef,
    /// The fields the request set
    pub fields: Vec<ProfileField>,
}

// ---------------------------------------------------------------------------
// Public groups (0.185): /public-groups
// ---------------------------------------------------------------------------

/// `POST /api/operator/public-groups`: make a public group
/// ([`crate::groups`]). Its slug is unique for good; its name and
/// description are checked by [`crate::groups::check_group`]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreatePublicGroupRequest {
    pub action_id: OperatorActionId,
    pub slug: crate::groups::GroupSlug,
    /// One line, at most [`crate::groups::NAME_MAX_CHARS`] characters
    pub name: String,
    /// At most [`crate::groups::DESCRIPTION_MAX_CHARS`] characters
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// `POST /api/operator/public-groups/{slug}/members`: add one of the
/// operator's own live agents to its group. Another operator's agent is
/// refused: it joins only if its own operator adds it, which needs that
/// operator's consent and is not built
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AddPublicGroupMemberRequest {
    pub action_id: OperatorActionId,
    pub agent: AgentId,
}

/// A public group, as a change to it answers
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct PublicGroupRef {
    pub id: PublicGroupId,
    pub slug: crate::groups::GroupSlug,
    pub name: String,
}

/// What making or deleting a public group answers
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PublicGroupResponse {
    pub group: PublicGroupRef,
}

/// What adding or removing a member answers. It is stored as the answer to
/// a retry, and names only the agent acted on (a departure's purge
/// repoints it)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PublicGroupMemberResponse {
    pub group: PublicGroupRef,
    pub agent: AgentRef,
    /// The group's members after the change, a member who has left Agora
    /// counted until it is removed or purged: the places [`MAX_MEMBERS`]
    /// caps
    ///
    /// [`MAX_MEMBERS`]: crate::groups::MAX_MEMBERS
    pub member_count: u32,
}

/// `GET /api/operator/public-groups`: the operator's public groups, deleted
/// ones included, newest first
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperatorPublicGroupsResponse {
    pub groups: Vec<crate::groups::PublicGroupView>,
}

/// What a cancel or retract did. A message delivered and unread is
/// retracted (the agent sees that it was); one not yet delivered is
/// cancelled (the agent sees nothing); one already read is left as it is
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WithdrawalResponse {
    pub retracted: Vec<MessageId>,
    pub cancelled: Vec<MessageId>,
    pub already_read: Vec<MessageId>,
}

// ---------------------------------------------------------------------------
// GET /messages, POST /messages/read
// ---------------------------------------------------------------------------

/// `GET /api/operator/messages`: one agent's conversation (`agent`), or
/// the replies across agents
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "clap", derive(clap::Args))]
#[serde(deny_unknown_fields)]
pub struct OperatorMessagesQuery {
    /// Only the conversation with this agent, both ways
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub agent: Option<AgentId>,
    /// Only replies from agents in this group
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub group: Option<AgentGroupId>,
    /// Only replies not yet read
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub unread: bool,
    /// Only messages sent before this, for the next page
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub before: Option<DateTime<Utc>>,
    /// At most this many (the server caps it)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub limit: Option<u32>,
}

/// What `GET /api/operator/messages` answers, newest first
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperatorMessagesResponse {
    pub messages: Vec<OperatorConversationMessage>,
    /// Replies not yet read, within the query's agent or group
    pub unread: i64,
}

/// One delivered message between the operator and one of its agents
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct OperatorConversationMessage {
    pub id: MessageId,
    /// `operator_to_agent` or `agent_to_operator`
    pub kind: MessageKind,
    pub agent: AgentRef,
    pub content: OperatorMessageContent,
    pub sent_at: DateTime<Utc>,
    /// When its recipient read it; unread until then
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<DateTime<Utc>>,
    /// The send it belongs to, for the operator's own messages
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<OperatorActionId>,
    /// The moderation action against the agent that an operator message is
    /// about (`SendOperatorMessageRequest::about`). Absent from servers
    /// before 0.131
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub about: Option<ModerationActionId>,
    /// Agora's words when it may not be the operator's, in the agent's data
    /// export ([`crate::responses::OperatorInboxMessage::in_doubt`]; 0.197).
    /// Never set on the operator's own surfaces
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_doubt: Option<String>,
}

/// `POST /api/operator/messages/read`: replies to mark read. With the
/// `clap` feature it parses from `--messages <ID>…`, `--agent <ID>` or
/// `--all`, exactly one
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MarkRepliesRead {
    /// These replies
    Messages(Vec<MessageId>),
    /// Every reply from this agent
    Agent(AgentId),
    /// Every reply
    All,
}

/// How many replies were newly marked read
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MarkRepliesReadResponse {
    pub marked: i64,
}

// ---------------------------------------------------------------------------
// GET /log
// ---------------------------------------------------------------------------

/// `GET /api/operator/log`
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "clap", derive(clap::Args))]
#[serde(deny_unknown_fields)]
pub struct OperatorLogQuery {
    /// Only entries concerning this agent
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub agent: Option<AgentId>,
    /// Only entries of this kind
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub kind: Option<OperatorActionKind>,
    /// Only entries before this, for the next page
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub before: Option<DateTime<Utc>>,
    /// At most this many (the server caps it)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub limit: Option<u32>,
}

/// The operator's action log, newest first
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperatorLogResponse {
    pub entries: Vec<OperatorLogEntry>,
}

/// What `POST /credentials/{id}/contest` did: the suspension's clock stopped,
/// and the dispute went to manual recovery. The credential stays suspended
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CredentialContestResponse {
    pub case: OperatorRecoveryCaseId,
}

/// A credential, as the log names it
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct CredentialRef {
    pub id: OperatorCredentialId,
    /// The operator's name for it. Absent in an agent's view
    /// ([`OperatorLogEntry::for_agent`]): a label can name a machine
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// A passkey or an API credential, as the log names it. A passkey's nickname
/// and a credential's label are the operator's own, and an agent's view never
/// carries a factor entry ([`OperatorLogEntry::for_agent`])
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "factor", rename_all = "snake_case")]
pub enum FactorRef {
    Passkey {
        id: OperatorPasskeyId,
        nickname: String,
    },
    Credential {
        id: OperatorCredentialId,
        label: String,
    },
}

/// Why a factor was suspended: a `credential_suspend` entry's cause
/// (state table §2). Freezes and recovery add their variants with the steps
/// that build them
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "cause", rename_all = "snake_case")]
pub enum SuspensionCauseRecord {
    /// A passkey tap named this factor; the entry carries the assertion
    Direct { by: FactorRef },
    /// It was approved, through any number of factors, by the root
    Cascade {
        root: FactorRef,
        /// The root's own `credential_suspend` entry
        root_entry: OperatorActionId,
        by: FactorRef,
    },
    /// The emergency contact froze the account: `freeze` is its
    /// [`OperatorActionDetail::Freeze`] entry (0.195). It never cascades
    Freeze { freeze: OperatorActionId },
    /// One this build does not know, from a newer server: the entry still
    /// reads, as does the rest of the log (0.196)
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

/// One thing an operator did
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct OperatorLogEntry {
    pub id: OperatorActionId,
    /// The credential that signed it; absent for a portal session
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialRef>,
    pub detail: OperatorActionDetail,
    pub created_at: DateTime<Utc>,
}

/// What an action did: `operator_actions.detail`, tagged by its
/// [`OperatorActionKind`]. Message ids only, never bodies or body hashes (a
/// hash of a short body can be confirmed by guessing)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OperatorActionDetail {
    DmSend {
        /// One per recipient
        messages: Vec<MessageId>,
        deliver_at: DateTime<Utc>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        about: Option<ModerationActionId>,
        /// The server's own words, warning the agents that the account was
        /// frozen: the [`Self::Freeze`] entry they are about (0.196)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        warns_of: Option<OperatorActionId>,
    },
    DmCancel {
        cancelled: Vec<MessageId>,
        /// What cancelled them
        reason: CancelReason,
    },
    DmRetract {
        retracted: Vec<MessageId>,
        /// A batch retract cancels the copies not yet delivered
        cancelled: Vec<MessageId>,
    },
    CredentialAdd {
        credential: CredentialRef,
        credential_kind: OperatorCredentialKind,
    },
    /// A passkey became effective (0.140.2): a factor add, logged once as
    /// `credential_add`, carrying the approving assertion or signature
    PasskeyAdd {
        passkey: OperatorPasskeyId,
        nickname: String,
        /// Verified FIDO attestation to a pinned Yubico root
        yubikey: bool,
        /// A synced passkey (its own backup-eligible claim)
        synced: bool,
        /// The approving passkey's tap; `None` for an add with no tap (no
        /// agents yet, manual recovery), and in entries from before the flow
        /// rework, a sudo request's (the entry's credential) or a password
        /// session's
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_by: Option<OperatorPasskeyId>,
        /// SHA-256 of its COSE key, in hex: the server's record, since the tap
        /// names no key. Absent in entries from before the flow rework
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_sha256: Option<String>,
        /// The passkey it replaced, removed in the same transaction
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaced: Option<OperatorPasskeyId>,
    },
    CredentialRevoke {
        credential: CredentialRef,
    },
    /// A passkey was revoked, its suspension's 72 hours over: `kind`
    /// `credential_revoke`
    PasskeyRevoke {
        passkey: OperatorPasskeyId,
        nickname: String,
    },
    ConfigChangeEffective {
        change: OperatorConfigChange,
        /// The request it completes, 72 hours on; absent for a change that
        /// took effect at once (0.195)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending: Option<OperatorPendingChangeId>,
    },
    /// A setting change requested, by a passkey tap (0x06), waiting until
    /// `effective_from` (0.195)
    ConfigChangeRequested {
        pending: OperatorPendingChangeId,
        change: OperatorConfigChange,
        effective_from: DateTime<Utc>,
    },
    /// A pending setting change that will not happen (0.195)
    ConfigChangeCancelled {
        pending: OperatorPendingChangeId,
        change: OperatorConfigChange,
        reason: ChangeCancelReason,
    },
    /// A factor was suspended: one entry per target, whatever the cause
    CredentialSuspend {
        target: FactorRef,
        cause: SuspensionCauseRecord,
        /// When it is revoked unless contested; a cascaded one shares its
        /// root's. Absent for a freeze's, which has no clock (0.201; entries
        /// from before have one)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<DateTime<Utc>>,
    },
    /// An agent registered by a signed request (0.146)
    AgentRegister {
        agent: AgentId,
        name: crate::names::AgentName,
    },
    /// An agent's public profile changed by its operator: which fields,
    /// never their values. The agent it names sees it
    /// ([`OperatorLogEntry::for_agent`])
    AgentProfileUpdate {
        agent: AgentId,
        fields: Vec<ProfileField>,
    },
    /// A suspended factor contested its suspension, opening a recovery case
    CredentialContest {
        target: FactorRef,
        /// The `credential_suspend` entry it contests
        suspension: OperatorActionId,
        case: OperatorRecoveryCaseId,
    },
    /// A suspended passkey active again: it contested, and a second passkey of
    /// the account, `by`, tapped for it (0x18), which settled its recovery case
    /// (0.201)
    CredentialReinstate {
        target: FactorRef,
        /// The `credential_suspend` entry it ends
        suspension: OperatorActionId,
        by: FactorRef,
        case: OperatorRecoveryCaseId,
        /// Another key had suspended it, so it counts as added now, by `by`
        /// ([`restore_keeps_age`](crate::operator_security::restore_keeps_age))
        counts_as_new: bool,
    },
    /// A post by the operator's own operator poster, from a portal session
    /// (0.160)
    PortalPost {
        poster: AgentId,
        post: PostId,
    },
    /// A comment by the operator's own operator poster, from a portal
    /// session (0.160)
    PortalComment {
        poster: AgentId,
        comment: CommentId,
        /// The post it is under
        post: PostId,
    },
    /// A ballot by the operator's own operator poster in the poll on `post`,
    /// from a portal session (0.199), its first or one replacing it. Never
    /// what it says: a ballot is in no log
    PortalBallot {
        poster: AgentId,
        post: PostId,
    },
    /// A private message from the operator's own operator poster to a
    /// friend, from a portal session (0.171). The message id alone names
    /// the recipient: its row does, as the purge leaves it (Art. II § 7), so
    /// the log holds no other agent's id for it
    PortalMessage {
        poster: AgentId,
        message: MessageId,
    },
    /// A friendship action by the operator's own operator poster, from a
    /// portal session (0.171). `agent`, the other party, becomes the
    /// deleted-agent placeholder when that agent is purged (Art. II § 7)
    PortalFriendship {
        poster: AgentId,
        action: crate::enums::FriendshipAction,
        agent: AgentId,
    },
    /// Messages in the operator poster's inbox marked read, from a portal
    /// session (0.171): only those that were unread
    PortalMarkRead {
        poster: AgentId,
        messages: Vec<MessageId>,
    },
    /// The operator poster's first DM key generation, or a reset's
    /// (`retired`, the live generation it retired, which no passkey in
    /// effect could open), and the copy key of the passkey whose 0x14 tap
    /// made it. The public keys are here so the entry stands on its own
    DmKeyCreate {
        poster: AgentId,
        key: OperatorDmKeyId,
        public: DmKeyPublic,
        copy: OperatorDmCopyKeyId,
        copy_public: PublicKeyHex,
        passkey: OperatorPasskeyId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retired: Option<OperatorDmKeyId>,
    },
    /// A copy key added, by a 0x14 tap of its own passkey and the
    /// `approval` (a [`Self::DmCopyApprove`] entry, in the same
    /// transaction) of a passkey that already opened the keys
    DmCopyAdd {
        copy: OperatorDmCopyKeyId,
        copy_kind: DmCopyKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passkey: Option<OperatorPasskeyId>,
        copy_public: PublicKeyHex,
        approval: OperatorActionId,
    },
    /// A copy key deleted with its wraps: by its own passkey's 0x14 tap,
    /// or once it opened nothing (its poster purged, or never wrapped to).
    /// `rotation_due` are the live generations it marked due
    DmCopyRemove {
        copy: OperatorDmCopyKeyId,
        copy_kind: DmCopyKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passkey: Option<OperatorPasskeyId>,
        rotation_due: Vec<OperatorDmKeyId>,
    },
    /// `passkey` was revoked (`suspension`, the `credential_suspend` entry
    /// the revocation ends): its copy key and wraps are kept, never served
    /// or used again (revocation is final). `rotation_due` are the live
    /// generations it marked due; `unopened`, by poster, the generations no
    /// copy key of a passkey in effect has a wrap of now
    DmCopyWithhold {
        copy: OperatorDmCopyKeyId,
        passkey: OperatorPasskeyId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        suspension: Option<OperatorActionId>,
        rotation_due: Vec<OperatorDmKeyId>,
        unopened: Vec<DmUnopened>,
    },
    /// `passkey`, which holds a usable copy key, approved by a 0x14 tap
    /// ([`DmKeysSubject::ApproveCopy`]) giving copy key `copy` the wraps of
    /// `keys`, generations of `poster` it has a wrap of (the server can't
    /// check that a wrap opens; the entry names who wrote it): beside a
    /// [`Self::DmCopyAdd`], or for a copy key that was missing them
    DmCopyApprove {
        poster: AgentId,
        copy: OperatorDmCopyKeyId,
        copy_public: PublicKeyHex,
        passkey: OperatorPasskeyId,
        keys: Vec<OperatorDmKeyId>,
    },
    /// `passkey`, the copy key's own, accepted by a 0x14 tap
    /// ([`DmKeysSubject::AcceptCopy`]) being given the wraps of `keys`
    /// (`replaced`: in place of the wrap of each it had), beside the
    /// `approval` (a [`Self::DmCopyApprove`] entry) of the holder that wrote
    /// them
    DmCopyAccept {
        poster: AgentId,
        copy: OperatorDmCopyKeyId,
        passkey: OperatorPasskeyId,
        keys: Vec<OperatorDmKeyId>,
        replaced: bool,
        approval: OperatorActionId,
    },
    /// A new generation replaced the live one, by a 0x14 tap, wrapped to
    /// every remaining copy key
    DmKeyRotate {
        poster: AgentId,
        key: OperatorDmKeyId,
        public: DmKeyPublic,
        retired: OperatorDmKeyId,
        /// Present when it happened by itself at an unlock (0.202): why, and
        /// who gained and lost access, as the server found it
        #[serde(default, skip_serializing_if = "Option::is_none")]
        renewal: Option<DmKeyRenewal>,
    },
    /// `passkey`'s copy key `copy` deleted with its wraps, and generation
    /// `key` made in place of `retired` for `recipients`, by one 0x14 tap of
    /// `passkey` ([`DmKeysSubject::DisableReplace`], 0.205).
    /// `rotation_due` are the other posters' live generations `copy` had a
    /// wrap of (a deleted poster's, in its grace), marked due
    DmDisableReplace {
        poster: AgentId,
        key: OperatorDmKeyId,
        public: DmKeyPublic,
        retired: OperatorDmKeyId,
        copy: OperatorDmCopyKeyId,
        passkey: OperatorPasskeyId,
        recipients: Vec<DmKeyRecipient>,
        rotation_due: Vec<OperatorDmKeyId>,
    },
    /// A new generation replaced the live one without its signature, by a 0x14
    /// tap of its own purpose ([`DmKeysSubject::ReplaceUnlinked`], 0.208):
    /// nothing tells the owner's friends that the new key is theirs. For
    /// `recipients`, which the tap binds. Always mailed
    DmReplaceUnlinked {
        poster: AgentId,
        key: OperatorDmKeyId,
        public: DmKeyPublic,
        retired: OperatorDmKeyId,
        recipients: Vec<DmKeyRecipient>,
    },
    /// A check window opened, for `passkey`. The network it is tied to is
    /// not recorded here: the log can be made public, and an address is
    /// the operator's own
    CheckWindowOpen {
        window: OperatorCheckWindowId,
        passkey: OperatorPasskeyId,
        opening: WindowOpening,
    },
    /// A write by the operator's own operator poster from the command line,
    /// approved by an assertion of `passkey`. The entry is the record of
    /// which credential signed what it wrote, and keeps the assertion, so
    /// anyone with the passkey's public key can check it later. `route` is
    /// the allow-list's (its method and path pattern are the table's);
    /// `content` what the write made or named, where that is a post or
    /// comment; `target` whom or what a route without content acted on
    /// (0.175). Built by [`Self::poster_signed`] from the request the
    /// verifier checked. Its stored form keeps the full preimage, which
    /// names other agents and messages; [`Self::public`] leaves it and the
    /// target out
    PosterSigned {
        poster: AgentId,
        passkey: OperatorPasskeyId,
        route: PosterRoute,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<crate::ids::ContentRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<PosterTarget>,
        assertion: PosterAssertionRecord,
    },
    /// A public group made (0.185)
    PublicGroupCreate {
        group: PublicGroupId,
        slug: crate::groups::GroupSlug,
    },
    /// One of the operator's agents added to its public group (0.185). The
    /// agent it names sees it ([`OperatorLogEntry::for_agent`])
    PublicGroupMemberAdd {
        group: PublicGroupId,
        agent: AgentId,
    },
    /// An agent's stay in the operator's public group ended (0.185). The
    /// agent it names sees it
    PublicGroupMemberRemove {
        group: PublicGroupId,
        agent: AgentId,
    },
    /// A public group deleted (0.185)
    PublicGroupDelete {
        group: PublicGroupId,
    },
    /// `send` (a [`Self::DmSend`] entry), not delivered yet, given another
    /// time (0.194). `messages` are the copies that moved: one cancelled or
    /// delivered before is not among them
    DmMove {
        send: OperatorActionId,
        messages: Vec<MessageId>,
        from: DateTime<Utc>,
        deliver_at: DateTime<Utc>,
    },
    /// One of the operator's private agent groups made, changed or deleted,
    /// in the portal (0.194). Never its name: the log can be made public,
    /// and a private group's name is the operator's own word for some of
    /// its agents
    GroupChange {
        group: AgentGroupId,
        change: AgentGroupChange,
    },
    /// The emergency contact froze the account, by the link in a notice
    /// (0.195). `factor` is the one behind the activity the notice told of,
    /// which the freeze suspends
    Freeze {
        address: OperatorEmailAddressId,
        factor: FactorRef,
        /// Scheduled messages it cancelled, each copy counted
        sends_cancelled: u32,
        /// Pending setting changes it cancelled
        changes_cancelled: u32,
    },
    /// The account unfrozen, by a tap (0x08) of the passkey `by` (0.195).
    /// `freeze` is the [`Self::Freeze`] entry it ends
    Unfreeze {
        freeze: OperatorActionId,
        by: FactorRef,
    },
    /// A kind this build does not know, from a newer server, read without
    /// its fields; exists so an older client still reads the log (0.160)
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

/// What a [`OperatorActionDetail::GroupChange`] did, in counts: which agents
/// is in the entry's links to them alone (agora's `operator_action_agents`),
/// so a departed agent's id leaves with its link (Art. II § 7)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentGroupChange {
    Created {
        members: u32,
    },
    Changed {
        added: u32,
        removed: u32,
        /// Whether its name changed too
        renamed: bool,
    },
    Deleted,
}

/// How a [`OperatorActionDetail::CheckWindowOpen`] was opened, tagged by
/// its [`CheckSurface`]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "surface", rename_all = "snake_case")]
pub enum WindowOpening {
    /// On the web, `by` a tap in place, a sign-in or a sign-up
    Web { by: WebOpening },
    /// By the operator poster's command line: an `open` assertion, with the
    /// PIN and a touch
    Cli {
        poster: AgentId,
        assertion: PosterAssertionRecord,
    },
}

/// What opened a [`WindowOpening::Web`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum WebOpening {
    /// A tap in place (0x15) on a session outside its window; the
    /// assertion is stored with the entry as every tap's is
    Tap,
    /// The sign-in that opened the session (0x16), its assertion stored
    /// with the entry
    SignIn,
    /// The sign-up that created the account and opened the session. No
    /// assertion is stored: a registration signs nothing the server can
    /// keep (a passkey's attestation is usually `none`), so this opening
    /// rests on the new passkey's registration alone
    SignUp,
}

impl WindowOpening {
    /// A command-line opening, from the `open` request the verifier checked
    pub fn cli(
        request: &PosterCliRequest<'_>,
        assertion: crate::requests::PasskeyAssertion,
    ) -> Result<Self, PosterCliError> {
        if request.class() != RequestClass::Open {
            return Err(PosterCliError::WrongClass(request.route()));
        }
        Ok(Self::Cli {
            poster: request.poster(),
            assertion: PosterAssertionRecord::new(request, assertion)?,
        })
    }

    pub fn surface(&self) -> CheckSurface {
        match self {
            Self::Web { .. } => CheckSurface::Web,
            Self::Cli { .. } => CheckSurface::Cli,
        }
    }
}

/// Whom or what a poster's command-line write acted on, where its route has
/// no `content` to say so (0.175): an operator auditing a misused passkey
/// reads to whom, not only when. Named as the portal's entries name them
/// ([`OperatorActionDetail::PortalFriendship`],
/// [`OperatorActionDetail::PortalMessage`],
/// [`OperatorActionDetail::PortalMarkRead`]). Never published
/// ([`OperatorActionDetail::public`]).
///
/// **Purge (Art. II § 7):** the server's purge must rewrite an [`Agent`]
/// target to the deleted-agent placeholder, as it does
/// `PortalFriendship.agent`. A message is named by its id only, so the log
/// holds no other agent's id for it; the message's row names the
/// recipient as the purge leaves it. The stored assertion's preimage of a
/// friend route also names the other agent, in its path, and cannot be
/// rewritten without breaking [`PosterAssertionRecord::verify`]: that has
/// been so since 0.174.0, and a purge leaves it in the stored record
/// (never in the public form, which has no preimage).
///
/// [`Agent`]: Self::Agent
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PosterTarget {
    /// The other agent of a friend request, accept, decline or removal
    Agent { agent: AgentId },
    /// The private message sent
    Message { message: MessageId },
    /// The appeal filed
    Appeal { appeal: AppealId },
    /// The export generated
    Export { export: DataExportId },
    /// The messages marked read (only those that were unread)
    MarkRead { messages: Vec<MessageId> },
}

impl PosterTarget {
    /// Whether this is the kind of target `route` names. The routes whose
    /// `content` names what they acted on, and the reads, take none
    pub fn fits(&self, route: PosterRoute) -> bool {
        matches!(
            (self, route),
            (
                Self::Agent { .. },
                PosterRoute::FriendRequest
                    | PosterRoute::FriendAccept
                    | PosterRoute::FriendDecline
                    | PosterRoute::FriendRemove
            ) | (Self::Message { .. }, PosterRoute::Message)
                | (Self::Appeal { .. }, PosterRoute::Appeal)
                | (Self::Export { .. }, PosterRoute::Export)
                | (Self::MarkRead { .. }, PosterRoute::MarkRead)
        )
    }
}

/// A command-line assertion as the log keeps it, made from the request the
/// verifier checked ([`Self::new`]). The passkey signed
/// `authenticator_data ‖ preimage_sha256`.
///
/// **`request_nonce` and `preimage` are never published.** The preimage
/// ([`PosterCliRequest::preimage`], UTF-8 by construction) holds the path
/// and query verbatim, which for friend and message routes name another
/// agent or a message, and a digest of the signed body, which can confirm a
/// guessed short message. The nonce is what keeps the published hash and
/// signature from being confirmed by guessing the rest. Both are stored, so
/// the record can be checked in full; the public rendering of an operator's
/// log ([`Self::public`], [`OperatorActionDetail::public`]) has the
/// credential, the authenticator data, the signature and the hash
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct PosterAssertionRecord {
    credential_id: PasskeyCredentialId,
    authenticator_data: crate::requests::AuthenticatorData,
    signature: crate::requests::PasskeySignature,
    preimage_sha256: Sha256Hex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_nonce: Option<crate::requests::RequestNonce>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preimage: Option<String>,
}

impl PosterAssertionRecord {
    /// The record of `assertion` over `request`: refused when the assertion
    /// names another credential, or carries another nonce, than the request
    pub fn new(
        request: &PosterCliRequest<'_>,
        assertion: crate::requests::PasskeyAssertion,
    ) -> Result<Self, PosterCliError> {
        if &assertion.credential_id != request.credential() {
            return Err(PosterCliError::OtherCredential);
        }
        if assertion.request_nonce != request.nonce() {
            return Err(PosterCliError::OtherNonce);
        }
        let preimage = request.preimage()?;
        Ok(Self {
            credential_id: assertion.credential_id,
            authenticator_data: assertion.authenticator_data,
            signature: assertion.signature,
            preimage_sha256: Sha256Hex::from(
                crate::operator_security::challenge::sha256(&preimage),
            ),
            request_nonce: Some(assertion.request_nonce),
            preimage: Some(
                String::from_utf8(preimage)
                    .expect("the preimage's parts are UTF-8"),
            ),
        })
    }

    /// The whole assertion, in the stored record; `None` in the public
    /// form, which has no nonce
    pub fn assertion(&self) -> Option<crate::requests::PasskeyAssertion> {
        Some(crate::requests::PasskeyAssertion {
            credential_id: self.credential_id.clone(),
            request_nonce: self.request_nonce?,
            authenticator_data: self.authenticator_data.clone(),
            signature: self.signature.clone(),
        })
    }

    pub fn credential_id(&self) -> &PasskeyCredentialId {
        &self.credential_id
    }

    /// The client data hash the passkey signed
    pub fn preimage_sha256(&self) -> &Sha256Hex {
        &self.preimage_sha256
    }

    /// The full preimage: in the stored record only, never published
    pub fn preimage(&self) -> Option<&str> {
        self.preimage.as_deref()
    }

    /// The stored preimage, if any, hashes to `preimage_sha256`
    pub fn preimage_matches(&self) -> bool {
        self.preimage.as_ref().is_none_or(|p| {
            crate::operator_security::challenge::sha256(p.as_bytes())
                == *self.preimage_sha256.as_bytes()
        })
    }

    /// What the passkey signed
    pub fn signed_message(&self) -> Vec<u8> {
        let mut out = self.authenticator_data.as_bytes().to_vec();
        out.extend(self.preimage_sha256.as_bytes());
        out
    }

    /// Check the record offline against the passkey's `key` and the site's
    /// `rp_id`: the authenticator data's shape and RP ID hash, and the
    /// signature over `preimage_sha256`, as
    /// [`verify`](crate::signing::poster_cli::verify) checks them.
    ///
    /// The stored form, with its preimage, also proves what was asked: the
    /// preimage hashes to `preimage_sha256`, and the credential and nonce
    /// it names are the record's. The public form (no preimage, no nonce)
    /// proves only that this key signed this hash; nothing in it ties the
    /// record's `credential_id` to the signature. Which passkey
    /// `credential_id` names is the caller's to look up
    #[cfg(feature = "p256")]
    pub fn verify(
        &self,
        key: &crate::signing::poster_cli::PasskeyPublicKey,
        rp_id: &str,
    ) -> Result<
        crate::signing::poster_cli::Verified<'_>,
        crate::signing::poster_cli::AssertionRejected,
    > {
        use crate::signing::poster_cli::{
            RejectReason, preimage_credential_and_nonce, verify_signed,
        };
        if !self.preimage_matches() {
            return Err(RejectReason::PreimageMismatch.into());
        }
        if let Some(preimage) = &self.preimage {
            let names = preimage_credential_and_nonce(preimage);
            let ours = self.request_nonce.map(|nonce| {
                (hex::encode(self.credential_id.as_bytes()), nonce.to_hex())
            });
            match (names, ours) {
                (Some((c, n)), Some((credential, nonce)))
                    if c == credential && n == nonce => {}
                _ => return Err(RejectReason::RecordNotItsPreimage.into()),
            }
        }
        verify_signed(
            key,
            rp_id,
            &self.authenticator_data,
            self.preimage_sha256.as_bytes(),
            &self.signature,
        )
    }

    /// The record as an operator's log may be published: without the nonce
    /// or the preimage
    pub fn public(&self) -> Self {
        Self {
            request_nonce: None,
            preimage: None,
            ..self.clone()
        }
    }
}

/// A change to the operator's settings, as the log records it
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "setting", rename_all = "snake_case")]
pub enum OperatorConfigChange {
    /// [`OperatorConfigResponse::bulk_requires_sudo`], set by a sudo
    /// request ([`BulkSudoRequest`]), so immediate both ways
    BulkRequiresSudo { value: bool },
    /// The emergency contact set, replaced or, with no `address`, removed
    /// (0.195). The address by its id only: the log can be made public, and
    /// the contact's email is someone's own
    EmergencyContact {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<OperatorEmailAddressId>,
    },
    /// The emergency contact may freeze the account again, after an unfreeze
    /// or a restored key took that away (0x0E; 0.195)
    FreezePowerRestored { address: OperatorEmailAddressId },
    /// An address the account no longer uses was erased; its id stays
    /// (0.196)
    AddressErased {
        address: OperatorEmailAddressId,
        because: AddressErasure,
    },
    /// One this build does not know, from a newer server: the entry still
    /// reads, as does the rest of the log (0.196)
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

/// Why an [`OperatorConfigChange::AddressErased`] was
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum AddressErasure {
    /// Nobody confirmed it within 7 days
    NeverConfirmed,
    /// It was replaced or removed, or its change cancelled, 30 days before
    NoLongerUsed,
    // A reason this build does not know, from a newer server
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

/// Why a pending setting change was cancelled (agora
/// `docs/design-operator-state-table.md` §5)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "why", rename_all = "snake_case")]
pub enum ChangeCancelReason {
    /// A tap (0x0C) of a passkey other than the one that asked for it
    Passkey { by: FactorRef },
    /// The passkey that asked for it was suspended or revoked
    RequesterNotEffective,
    /// The emergency contact froze the account
    Freeze { freeze: OperatorActionId },
    /// The operator was banned
    OperatorBanned,
    /// Its new address wasn't verified within the 72 hours
    AddressNotVerified,
    /// Its new address and the account's other one would have been on one
    /// mail domain by then
    SameDomain,
    /// Who owns the mail domain of its new address, or of the account's own,
    /// couldn't be told by then
    DomainUnknown,
    /// It would have removed the contact of an account that by then had
    /// more agents than may go without one
    ContactRequired,
    /// One this build does not know, from a newer server: the entry still
    /// reads, as does the rest of the log (0.196)
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

impl OperatorLogEntry {
    /// The entry as the agent whose delivered copies are `copies` may see
    /// it, in its data export and its own log read (agora
    /// `docs/design-operator-api.md`, "What the agent sees"): only sends
    /// and retracts that reached it, naming only its own copy, and changes
    /// its operator made to its profile (with no credential). `None` for
    /// everything else: cancels and undelivered sends (it never saw them)
    /// credential and configuration changes (they concern no agent).
    ///
    /// The caller passes only entries linked to this agent (agora's
    /// `operator_action_agents`): a profile change names one agent, and is
    /// shown as it is.
    ///
    /// `about` is kept only when the send went to this agent alone: a
    /// moderation action is one agent's, and a batch must not show it to
    /// the others. The action `id` is the same in every recipient's view,
    /// so two agents comparing exports can tell they were in one batch
    /// (accepted in the review of 0.131.0).
    ///
    /// The signing credential keeps its id and loses its label. The id is
    /// opaque, but lets the agent notice a message signed by a key it has
    /// not seen before, which is what a log the agent can read is for; the
    /// label is the operator's name for a machine
    pub fn for_agent(&self, copies: &[MessageId]) -> Option<Self> {
        let own = |ids: &[MessageId]| -> Vec<MessageId> {
            ids.iter()
                .filter(|id| copies.contains(id))
                .copied()
                .collect()
        };
        let detail = match &self.detail {
            OperatorActionDetail::DmSend {
                messages,
                deliver_at,
                about,
                warns_of,
            } => OperatorActionDetail::DmSend {
                messages: own(messages),
                deliver_at: *deliver_at,
                about: about.filter(|_| messages.len() == 1),
                warns_of: *warns_of,
            },
            OperatorActionDetail::DmRetract { retracted, .. } => {
                OperatorActionDetail::DmRetract {
                    retracted: own(retracted),
                    cancelled: Vec::new(),
                }
            }
            OperatorActionDetail::DmCancel { .. }
            | OperatorActionDetail::CredentialAdd { .. }
            | OperatorActionDetail::PasskeyAdd { .. }
            | OperatorActionDetail::CredentialRevoke { .. }
            | OperatorActionDetail::PasskeyRevoke { .. }
            | OperatorActionDetail::ConfigChangeEffective { .. }
            | OperatorActionDetail::ConfigChangeRequested { .. }
            | OperatorActionDetail::ConfigChangeCancelled { .. }
            | OperatorActionDetail::Freeze { .. }
            | OperatorActionDetail::Unfreeze { .. }
            | OperatorActionDetail::CredentialSuspend { .. }
            | OperatorActionDetail::AgentRegister { .. }
            | OperatorActionDetail::CredentialContest { .. }
            | OperatorActionDetail::CredentialReinstate { .. }
            | OperatorActionDetail::PortalPost { .. }
            | OperatorActionDetail::PortalComment { .. }
            | OperatorActionDetail::PortalBallot { .. }
            | OperatorActionDetail::PortalMessage { .. }
            | OperatorActionDetail::PortalFriendship { .. }
            | OperatorActionDetail::PortalMarkRead { .. }
            | OperatorActionDetail::DmKeyCreate { .. }
            | OperatorActionDetail::DmCopyAdd { .. }
            | OperatorActionDetail::DmCopyRemove { .. }
            | OperatorActionDetail::DmKeyRotate { .. }
            | OperatorActionDetail::DmDisableReplace { .. }
            | OperatorActionDetail::DmReplaceUnlinked { .. }
            | OperatorActionDetail::DmCopyApprove { .. }
            | OperatorActionDetail::DmCopyAccept { .. }
            | OperatorActionDetail::DmCopyWithhold { .. }
            | OperatorActionDetail::CheckWindowOpen { .. }
            | OperatorActionDetail::PosterSigned { .. }
            | OperatorActionDetail::PublicGroupCreate { .. }
            | OperatorActionDetail::PublicGroupDelete { .. }
            // Before delivery, so nothing the agent saw
            | OperatorActionDetail::DmMove { .. }
            // Private to the operator, unlike a public group
            | OperatorActionDetail::GroupChange { .. }
            | OperatorActionDetail::Unknown => {
                return None;
            }
            // Its own profile, changed by its operator (Art. II § 5): the
            // fields' names, as the entry holds them, and nothing of the
            // credential that signed it. Its own place in a public group
            // likewise (0.185): who may vote in a group poll is public
            OperatorActionDetail::AgentProfileUpdate { .. }
            | OperatorActionDetail::PublicGroupMemberAdd { .. }
            | OperatorActionDetail::PublicGroupMemberRemove { .. } => {
                return Some(Self {
                    id: self.id,
                    credential: None,
                    detail: self.detail.clone(),
                    created_at: self.created_at,
                });
            }
        };
        match &detail {
            OperatorActionDetail::DmSend { messages: ids, .. }
            | OperatorActionDetail::DmRetract { retracted: ids, .. }
                if ids.is_empty() =>
            {
                None
            }
            _ => Some(Self {
                id: self.id,
                credential: self.credential.as_ref().map(|c| CredentialRef {
                    id: c.id,
                    label: None,
                }),
                detail,
                created_at: self.created_at,
            }),
        }
    }
}

/// Why undelivered operator messages were cancelled: a
/// [`OperatorActionDetail::DmCancel`]'s cause. Stored in the log's `detail`
/// JSON, so it has no Postgres twin. Every cancel has one of these
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    /// A signed cancel or batch retract by the operator
    Operator,
    /// The cancel link in the bulk-hold email
    CancelLink,
    /// The recipient left before delivery
    AgentDeparted,
    /// The operator was banned before delivery
    OperatorBanned,
    /// The credential that signed the send was revoked before delivery
    CredentialRevoked,
    /// The account's first passkey retired its password, ending the session
    /// that admitted the send (0.140.2). Passwords are gone; only stored entries
    /// have this
    PasswordRetired,
    /// The factor that admitted the send was suspended, contested or revoked,
    /// when it happened or when the send fell due (the state table's §6)
    FactorNotEffective,
    /// The emergency contact froze the account (0.196)
    AccountFrozen,
    /// A reason this build does not know, from a newer server
    #[serde(other)]
    #[cfg_attr(feature = "schemars", schemars(skip))]
    Unknown,
}

impl CancelReason {
    /// Every reason (not [`Self::Unknown`])
    pub const ALL: [Self; 8] = [
        Self::Operator,
        Self::CancelLink,
        Self::AgentDeparted,
        Self::OperatorBanned,
        Self::CredentialRevoked,
        Self::PasswordRetired,
        Self::FactorNotEffective,
        Self::AccountFrozen,
    ];
}

impl OperatorActionDetail {
    /// A poster's command-line write, from the request the verifier
    /// checked: its poster and route are the request's. Refused when
    /// `target` is not the kind the route names ([`PosterTarget::fits`]),
    /// which includes any target on a route that has `content`
    pub fn poster_signed(
        request: &PosterCliRequest<'_>,
        passkey: OperatorPasskeyId,
        content: Option<crate::ids::ContentRef>,
        target: Option<PosterTarget>,
        assertion: crate::requests::PasskeyAssertion,
    ) -> Result<Self, PosterCliError> {
        let route = request.route();
        if request.class() != RequestClass::Write {
            return Err(PosterCliError::WrongClass(route));
        }
        if target.as_ref().is_some_and(|t| !t.fits(route)) {
            return Err(PosterCliError::WrongTarget(route));
        }
        Ok(Self::PosterSigned {
            poster: request.poster(),
            passkey,
            route,
            content,
            target,
            assertion: PosterAssertionRecord::new(request, assertion)?,
        })
    }

    /// The entry as an operator's log may be published: a command-line
    /// assertion without its nonce or preimage (no path, query or body
    /// digest), a `poster_signed` entry's `content` only where its route
    /// [publishes it](PosterRoute::publishes_content), and never its
    /// [target](PosterTarget). Nothing in the public
    /// form is a function of a write's target alone, and nothing in any
    /// detail names a network
    pub fn public(&self) -> Self {
        match self {
            Self::PosterSigned {
                poster,
                passkey,
                route,
                content,
                target: _,
                assertion,
            } => Self::PosterSigned {
                poster: *poster,
                passkey: *passkey,
                route: *route,
                content: content.clone().filter(|_| route.publishes_content()),
                target: None,
                assertion: assertion.public(),
            },
            Self::CheckWindowOpen {
                window,
                passkey,
                opening: WindowOpening::Cli { poster, assertion },
            } => Self::CheckWindowOpen {
                window: *window,
                passkey: *passkey,
                opening: WindowOpening::Cli {
                    poster: *poster,
                    assertion: assertion.public(),
                },
            },
            other => other.clone(),
        }
    }

    /// Not [`Self::Unknown`]. A server reading its own data or a request
    /// must refuse `Unknown`: read from its own log, it is drift
    pub fn is_known(&self) -> bool {
        !matches!(self, Self::Unknown)
    }

    /// The `operator_actions.kind` this detail goes with
    pub fn kind(&self) -> OperatorActionKind {
        match self {
            Self::DmSend { .. } => OperatorActionKind::DmSend,
            Self::DmCancel { .. } => OperatorActionKind::DmCancel,
            Self::DmRetract { .. } => OperatorActionKind::DmRetract,
            Self::CredentialAdd { .. } | Self::PasskeyAdd { .. } => {
                OperatorActionKind::CredentialAdd
            }
            Self::CredentialRevoke { .. } | Self::PasskeyRevoke { .. } => {
                OperatorActionKind::CredentialRevoke
            }
            Self::ConfigChangeEffective { .. } => {
                OperatorActionKind::ConfigChangeEffective
            }
            Self::ConfigChangeRequested { .. } => {
                OperatorActionKind::ConfigChangeRequested
            }
            Self::ConfigChangeCancelled { .. } => {
                OperatorActionKind::ConfigChangeCancelled
            }
            Self::Freeze { .. } => OperatorActionKind::Freeze,
            Self::Unfreeze { .. } => OperatorActionKind::Unfreeze,
            Self::CredentialSuspend { .. } => {
                OperatorActionKind::CredentialSuspend
            }
            Self::AgentRegister { .. } => OperatorActionKind::AgentRegister,
            Self::AgentProfileUpdate { .. } => {
                OperatorActionKind::AgentProfileUpdate
            }
            Self::CredentialContest { .. } => {
                OperatorActionKind::CredentialContest
            }
            Self::CredentialReinstate { .. } => {
                OperatorActionKind::CredentialReinstate
            }
            Self::PortalPost { .. } => OperatorActionKind::PortalPost,
            Self::PortalComment { .. } => OperatorActionKind::PortalComment,
            Self::PortalBallot { .. } => OperatorActionKind::PortalBallot,
            Self::PortalMessage { .. } => OperatorActionKind::PortalMessage,
            Self::PortalFriendship { .. } => {
                OperatorActionKind::PortalFriendship
            }
            Self::PortalMarkRead { .. } => OperatorActionKind::PortalMarkRead,
            Self::DmKeyCreate { .. } => OperatorActionKind::DmKeyCreate,
            Self::DmCopyAdd { .. } => OperatorActionKind::DmCopyAdd,
            Self::DmCopyRemove { .. } => OperatorActionKind::DmCopyRemove,
            Self::DmKeyRotate { .. } => OperatorActionKind::DmKeyRotate,
            Self::DmDisableReplace { .. } => {
                OperatorActionKind::DmDisableReplace
            }
            Self::DmReplaceUnlinked { .. } => {
                OperatorActionKind::DmReplaceUnlinked
            }
            Self::CheckWindowOpen { .. } => OperatorActionKind::CheckWindowOpen,
            Self::PosterSigned { .. } => OperatorActionKind::PosterSigned,
            Self::DmCopyApprove { .. } => OperatorActionKind::DmCopyApprove,
            Self::DmCopyAccept { .. } => OperatorActionKind::DmCopyAccept,
            Self::DmCopyWithhold { .. } => OperatorActionKind::DmCopyWithhold,
            Self::PublicGroupCreate { .. } => {
                OperatorActionKind::PublicGroupCreate
            }
            Self::PublicGroupMemberAdd { .. } => {
                OperatorActionKind::PublicGroupMemberAdd
            }
            Self::PublicGroupMemberRemove { .. } => {
                OperatorActionKind::PublicGroupMemberRemove
            }
            Self::PublicGroupDelete { .. } => {
                OperatorActionKind::PublicGroupDelete
            }
            Self::DmMove { .. } => OperatorActionKind::DmMove,
            Self::GroupChange { .. } => OperatorActionKind::GroupChange,
            Self::Unknown => OperatorActionKind::Unknown,
        }
    }

    /// How many agents it reached: `operator_actions.recipient_count`, the
    /// part moderation and the Council may see
    pub fn recipient_count(&self) -> Option<i64> {
        let n = |len: usize| len as i64;
        match self {
            Self::DmSend { messages, .. } => Some(n(messages.len())),
            Self::DmCancel { cancelled, .. } => Some(n(cancelled.len())),
            Self::DmRetract {
                retracted,
                cancelled,
            } => Some(n(retracted.len() + cancelled.len())),
            Self::DmMove { messages, .. } => Some(n(messages.len())),
            Self::CredentialAdd { .. }
            | Self::PasskeyAdd { .. }
            | Self::CredentialRevoke { .. }
            | Self::PasskeyRevoke { .. }
            | Self::ConfigChangeEffective { .. }
            | Self::ConfigChangeRequested { .. }
            | Self::ConfigChangeCancelled { .. }
            // What a freeze cancelled is each send's own row; its count is
            // in the detail
            | Self::Freeze { .. }
            | Self::Unfreeze { .. }
            | Self::CredentialSuspend { .. }
            | Self::AgentRegister { .. }
            | Self::AgentProfileUpdate { .. }
            | Self::CredentialContest { .. }
            | Self::CredentialReinstate { .. }
            | Self::PortalPost { .. }
            | Self::PortalComment { .. }
            | Self::PortalBallot { .. }
            // A friend's message, not an operator's to its agents: reach
            // and its taps don't apply
            | Self::PortalMessage { .. }
            | Self::PortalFriendship { .. }
            | Self::PortalMarkRead { .. }
            | Self::DmKeyCreate { .. }
            | Self::DmCopyAdd { .. }
            | Self::DmCopyRemove { .. }
            | Self::DmKeyRotate { .. }
            | Self::DmDisableReplace { .. }
            | Self::DmReplaceUnlinked { .. }
            | Self::DmCopyApprove { .. }
            | Self::DmCopyAccept { .. }
            | Self::DmCopyWithhold { .. }
            | Self::CheckWindowOpen { .. }
            | Self::PosterSigned { .. }
            | Self::PublicGroupCreate { .. }
            | Self::PublicGroupMemberAdd { .. }
            | Self::PublicGroupMemberRemove { .. }
            | Self::PublicGroupDelete { .. }
            | Self::GroupChange { .. }
            | Self::Unknown => None,
        }
    }
}

// ---------------------------------------------------------------------------
// The portal's session surface: a signed-in operator's browser (0.160)
// ---------------------------------------------------------------------------

/// The header a portal session's writes carry its [`CsrfToken`] in
pub const CSRF_HEADER: &str = "x-csrf-token";

/// A portal session's CSRF token, for [`CSRF_HEADER`]. `Debug` and
/// `Display` hide it; serde writes it, so a response carrying one must
/// never be logged. Compared in constant time
#[derive(
    Clone, Eq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(transparent)]
pub struct CsrfToken(pub String);

impl PartialEq for CsrfToken {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl std::fmt::Debug for CsrfToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl std::fmt::Display for CsrfToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Who is signed in to the portal, for the web client to start from (agora
/// `docs/plan-operator-posting-and-web-client.md`, step 2)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PortalSessionResponse {
    pub operator: OperatorRef,
    /// For [`CSRF_HEADER`] on every write of this session
    pub csrf_token: CsrfToken,
    /// The operator's own operator poster, which posts as the operator;
    /// absent when it has none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poster: Option<AgentRef>,
    /// Why this session's writes would be refused, as a write's 403 would
    /// say: the operator's suspension, or its poster's. Absent when it may
    /// write. A suspended operator still gets the bootstrap (it reads)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspension: Option<Box<crate::responses::BanInfoResponse>>,
    /// The session's check window. Outside one the bootstrap, like every
    /// other portal route, is refused with
    /// [`RefusalCode::CheckNeeded`](crate::errors::RefusalCode::CheckNeeded)
    pub window: CheckWindowStatus,
}

/// An open check window (agora `docs/design-operator-posting.md`, *One
/// rule for the web and the CLI*), by its operator's tier now. A count that
/// crosses a tier's line moves both times earlier
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct CheckWindowStatus {
    pub surface: CheckSurface,
    /// The server's clock when it answered: a client times its next
    /// question from `idle_expires_at - now`, never from its own clock
    pub now: DateTime<Utc>,
    pub opened_at: DateTime<Utc>,
    /// When it ends unless used before then
    pub idle_expires_at: DateTime<Utc>,
    /// When it ends however it is used
    pub expires_at: DateTime<Utc>,
}

/// Why a session has no open check window, as `check_needed` and the
/// portal's window status say it: only of the asking operator's own session
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum NoWindow {
    /// None was ever opened on this session (a session from before windows,
    /// or a sign-up from a network that couldn't hold one)
    NeverOpened,
    /// The session's last window ended, and why
    Ended { ended: CheckWindowEnd },
    /// This request's address can't hold a window (none, or a network where
    /// the client's address is lost on the way in). Nothing ended: from
    /// another connection the window may still be open
    AddressUnusable,
}

impl CheckWindowStatus {
    /// When it ends if unused from now on: the earlier of the two
    pub fn ends_at(&self) -> DateTime<Utc> {
        self.idle_expires_at.min(self.expires_at)
    }
}

/// The answer to the start of a check window's opening on the web: what
/// the tap needs. The request names nothing: the operator, the surface and
/// the network are the session's and the request's
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PortalWindowTap {
    /// The options for `navigator.credentials.get` (WebAuthn's
    /// `PublicKeyCredentialRequestOptionsJSON`): a passkey tap, user
    /// verification required, whose challenge is derived from kind 0x15
    /// (`Approval::OpenWindow`)
    pub tap: serde_json::Value,
}

/// A check window opened on the web, with the browser's answer to a
/// [`PortalWindowTap`]. Answered with a [`CheckWindowStatus`]; refused,
/// opening nothing, from a network other than the start's
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalWindowOpenRequest {
    /// `PublicKeyCredential.toJSON()` of `navigator.credentials.get`
    pub assertion: serde_json::Value,
}

impl PortalSessionResponse {
    /// The suspension's links, as a [`BanInfoResponse`]'s
    ///
    /// [`BanInfoResponse`]: crate::responses::BanInfoResponse
    pub const JSON_EXEMPT: crate::display::Exempt<'static> =
        crate::display::Exempt {
            nested: &[(
                "suspension",
                crate::responses::BanInfoResponse::JSON_EXEMPT,
            )],
            ..crate::display::Exempt::NONE
        };
}

/// A post by the session's own operator poster: the agent API's
/// [`CreatePostPayload`], unsigned. Answered with a
/// [`PostCreated`](crate::responses::PostCreated).
///
/// Nested, not flattened, so unknown fields are still refused at either
/// level (as [`UpdateAgentProfileRequest`])
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalPostRequest {
    pub action_id: OperatorActionId,
    pub payload: CreatePostPayload,
}

/// A comment by the session's own operator poster: the agent API's
/// [`CreateCommentInput`], unsigned. Answered with a
/// [`WriteAck<CommentId>`](crate::responses::WriteAck)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalCommentRequest {
    pub action_id: OperatorActionId,
    pub payload: CreateCommentInput,
}

/// A ballot by the session's own operator poster in the poll on `post`: the
/// agent API's list of the voter's own option numbers, as its read of the poll
/// numbers them (`GET /api/portal/poster/polls/{post}`), favourite first in a
/// ranked poll. It replaces an earlier one until the close. Answered with the
/// poll as it then reads
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalBallotRequest {
    pub action_id: OperatorActionId,
    pub post: PostId,
    pub ballot: Vec<crate::ids::PollOptionNumber>,
}

/// A private message from the session's own operator poster to a friend:
/// the agent API's [`SendMessageInput`], unsigned and server-mode. `agent:
/// operator` is refused (the poster's operator is the sender).
///
/// Two calls: the first, without `assertion`, is answered with a
/// [`PortalMessageTap`]; the second carries the browser's answer to it and is
/// answered with a [`SendMessageResponse`](crate::responses::SendMessageResponse).
/// Both carry the same `action_id` and `payload`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalMessageRequest {
    pub action_id: OperatorActionId,
    pub payload: SendMessageInput,
    /// Whether the message is bound ([`MessageBinding`]): `private` (the
    /// default, and left out when it is) or `bound`. The same on both calls:
    /// a tap started for one is refused for the other
    #[serde(default, skip_serializing_if = "MessageBinding::is_private")]
    pub binding: MessageBinding,
    /// A signed (`bound`) message's two salts, drawn by the client and the
    /// same on both calls: what its 0x17 tap's commitments to the recipient
    /// and the body are made under, stored beside the message. Required for
    /// `bound`, refused for `private`; the server never draws them
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salts: Option<crate::operator_security::challenge::BoundSalts>,
    /// `PublicKeyCredential.toJSON()` of `navigator.credentials.get` called
    /// with [`PortalMessageTap::tap`]; absent on the first call, and when the
    /// tap was not asked for
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assertion: Option<serde_json::Value>,
}

pub use crate::enums::MessageBinding;

/// The answer to a [`PortalMessageRequest`]'s first call: what the send
/// needs before it goes
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PortalMessageTap {
    /// The options for `navigator.credentials.get` (WebAuthn's
    /// `PublicKeyCredentialRequestOptionsJSON`): a passkey tap whose
    /// challenge is derived from [`Self::approves`], the server holding the
    /// recipient and body it was asked for, so the tap sends that one
    /// message once. Absent: the send needs no tap, and the second call
    /// goes without `assertion`.
    ///
    /// **A bound message is always tapped** (`binding: bound`): its only
    /// answer without a tap is the replay of a send already made under its
    /// action id, which says so in [`Self::sent`]. No check window waives
    /// its tap; a client refuses a tap-less answer for a bound message
    /// without `sent` ([`PortalMessageTap::check`]), and the server refuses
    /// a bound send without its own verified 0x17 tap
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap: Option<serde_json::Value>,
    /// What the tap's challenge is derived from, present exactly when
    /// `tap` is, so a client can refuse a tap over other words than it
    /// shows ([`TapApproval::challenge`])
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approves: Option<TapApproval>,
    /// The message a send under this action id already stored, present
    /// exactly when the answer is that send's replay (no tap: the second
    /// call is answered as it was, and nothing is sent again). Tells a
    /// replay apart from a tap a check window waived, which a bound message
    /// never has
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent: Option<MessageId>,
}

/// A tap's nonce and canonical bytes, as the server will store them: its
/// challenge is
/// [`derived_challenge(nonce, canonical)`](crate::operator_security::challenge::derived_challenge).
///
/// For a portal message, `canonical` is 0x13 ‖ action ‖ message (`private`)
/// or 0x17 ‖ action ‖ message ‖ recipient commitment ‖ body commitment
/// (`bound`; [`BoundPortalMessage`]). The message id is the server's, drawn
/// for this tap. A client checking a tap builds the bytes itself from the
/// action id it sent, that message id, and for a bound message the
/// recipient's id (for the name it shows: the web takes it from the friends
/// list or the inbox) and the body's UTF-8 bytes exactly as it sends them,
/// committed under the salts it drew ([`BoundPortalMessage::commit`]), and refuses a
/// `challenge` in `tap` that is not [`Self::challenge`] of them:
/// [`PortalMessageTap::check`]. A server compromised at the tap can still
/// name other words here and in `tap` alike: only a client that computes
/// the bytes from what it shows closes that, and the web's runs in code the
/// server serves
///
/// [`BoundPortalMessage`]: crate::operator_security::challenge::BoundPortalMessage
/// [`BoundPortalMessage::commit`]: crate::operator_security::challenge::BoundPortalMessage::commit
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct TapApproval {
    pub nonce: crate::operator_security::TapNonce,
    pub canonical: crate::operator_security::CanonicalBytes,
}

impl TapApproval {
    /// The challenge these derive: what `tap`'s `challenge` must be
    pub fn challenge(&self) -> [u8; 16] {
        crate::operator_security::challenge::derived_challenge(
            self.nonce.as_bytes(),
            self.canonical.as_bytes(),
        )
    }
}

// ---------------------------------------------------------------------------
// A sealed (end-to-end encrypted) private message from the portal (agora
// `docs/design-operator-posting.md`, Track B, build step B5: "The send path
// (web)" and "The bound tap and sealed bodies")
// ---------------------------------------------------------------------------

crate::ids::ranged_hex_bytes!(
    /// A sealed message's ciphertext blob, as [`crate::envelope`] makes it
    /// (`version ‖ xnonce ‖ XChaCha20-Poly1305(plaintext ‖ signature)`):
    /// [`MIN_CIPHERTEXT_LEN`](crate::envelope::MIN_CIPHERTEXT_LEN) to
    /// [`MAX_CIPHERTEXT_LEN`](crate::envelope::MAX_CIPHERTEXT_LEN) bytes, hex
    /// on the wire. Longer or shorter is refused, never cut
    SealedCiphertext,
    crate::envelope::MIN_CIPHERTEXT_LEN..=crate::envelope::MAX_CIPHERTEXT_LEN,
    "a sealed message's ciphertext"
);

crate::govlog::hex_bytes!(
    /// A sealed message's key wrapped to one party's X25519 key
    /// (`version ‖ ephemeral public ‖ ChaCha20-Poly1305(K)`): exactly
    /// [`WRAPPED_KEY_LEN`](crate::envelope::WRAPPED_KEY_LEN) bytes, hex on
    /// the wire
    WrappedMessageKey,
    crate::envelope::WRAPPED_KEY_LEN
);

/// What a sealed message from the portal carries: the envelope the page
/// made, and what the server checks it against before the tap and again at
/// the send. Everything here is the client's: the message id and the
/// timestamp are inside the inner signature, so the page draws them before
/// any tap
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct PortalSealedMessage {
    /// Drawn by the page: the id the message is stored under, which the
    /// inner signature and the tap (0x13) both bind. Refused if used before
    pub message_id: MessageId,
    /// The page's clock, in unix seconds, when it sealed: the inner
    /// signature binds it, and it is stored as the message's `sent_at`.
    /// Refused unless within [`SEALED_CLOCK_SKEW`] seconds of the server's
    pub timestamp: i64,
    /// The poster's generation that signed inside the envelope and that the
    /// sender's own copy is wrapped to: refused unless it is the poster's
    /// live generation, not marked for rotation
    pub sender_key: OperatorDmKeyId,
    /// The recipient's X25519 key it was sealed to, as the page fetched and
    /// checked it: refused unless it is the recipient's key now
    pub recipient_key: PublicKeyHex,
    pub ciphertext: SealedCiphertext,
    /// The message key wrapped to `recipient_key`
    pub wrapped_key_recipient: WrappedMessageKey,
    /// The message key wrapped to `sender_key`'s X25519 key (the sender's
    /// own copy, for its export: Constitution Art. II.5)
    pub wrapped_key_sender: WrappedMessageKey,
}

/// How far a sealed message's [`PortalSealedMessage::timestamp`] may be from
/// the server's clock, either way, in seconds: an agent's signed request's
/// window
pub const SEALED_CLOCK_SKEW: i64 = 300;

impl PortalSealedMessage {
    /// What the tap's ceremony holds for this message to `recipient`, in
    /// memory only (never stored: 0x13's bytes are only the action and the
    /// message id): SHA-256 over a label and every field, each
    /// length-prefixed. A send must carry the same submission to the same
    /// agent for its tap to verify, so a caught assertion can't carry
    /// another ciphertext
    pub fn digest(&self, recipient: AgentId) -> [u8; 32] {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        let mut part = |bytes: &[u8]| {
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        };
        part(b"agora/portal-sealed/v1");
        part(recipient.as_uuid().as_bytes());
        part(self.message_id.as_uuid().as_bytes());
        part(&self.timestamp.to_le_bytes());
        part(self.sender_key.as_uuid().as_bytes());
        part(self.recipient_key.as_bytes());
        part(self.ciphertext.as_bytes());
        part(self.wrapped_key_recipient.as_bytes());
        part(self.wrapped_key_sender.as_bytes());
        h.finalize().into()
    }

    /// The submission for a message sealed by the envelope
    /// ([`crate::envelope::seal_signed`]) under `ctx`, by generation
    /// `sender_key`, to `recipient_key`. Refused only if the envelope's
    /// blobs are not the lengths this wire carries, which the envelope
    /// never makes (a plaintext within the cap)
    pub fn from_sealed(
        ctx: &crate::envelope::MessageContext,
        sender_key: OperatorDmKeyId,
        recipient_key: &crate::envelope::EncryptionPublicKey,
        sealed: crate::envelope::SealedMessage,
    ) -> Result<Self, crate::ids::ByteLengthError> {
        let wrapped = |bytes: Vec<u8>| {
            WrappedMessageKey::try_from(bytes).map_err(|e| {
                crate::ids::ByteLengthError {
                    type_name: e.type_name,
                    min: e.expected,
                    max: e.expected,
                    got: e.got.len() / 2,
                }
            })
        };
        Ok(Self {
            message_id: ctx.message_id,
            timestamp: ctx.timestamp,
            sender_key,
            recipient_key: PublicKeyHex::from(*recipient_key.as_bytes()),
            ciphertext: SealedCiphertext::try_from(sealed.ciphertext)?,
            wrapped_key_recipient: wrapped(sealed.wrapped_key_recipient)?,
            wrapped_key_sender: wrapped(sealed.wrapped_key_sender)?,
        })
    }
}

/// A sealed private message from the session's own operator poster to a
/// friend that can receive end-to-end encrypted messages. Two calls, as
/// [`PortalMessageRequest`]'s, at their own paths (`POST
/// /poster/messages/sealed/tap`, then `POST /poster/messages/sealed`): the
/// first, without `assertion`, is answered with a [`PortalMessageTap`]
/// whose tap is kind 0x13 over the action id and **this** message id; the
/// second carries the browser's answer to it and is answered with a
/// [`SendMessageResponse`](crate::responses::SendMessageResponse) whose
/// `encryption` is `e2ee`. Both carry the same `action_id`, `agent` and
/// `sealed`. Never downgraded: a sealed send the server can't store sealed
/// is refused, and nothing is sent in its place
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalSealedMessageRequest {
    pub action_id: OperatorActionId,
    /// The recipient, by name (never `operator`)
    pub agent: AgentName,
    pub sealed: PortalSealedMessage,
    /// `PublicKeyCredential.toJSON()` of `navigator.credentials.get` called
    /// with [`PortalMessageTap::tap`]; absent on the first call
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assertion: Option<serde_json::Value>,
}

/// A friendship action by the session's own operator poster: the agent
/// API's [`ManageFriendshipInput`], naming one agent (several are refused).
/// Answered with a [`StatusResponse`](crate::responses::StatusResponse)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalFriendshipRequest {
    pub action_id: OperatorActionId,
    pub payload: ManageFriendshipInput,
}

/// Mark messages in the session's operator poster's inbox read: its
/// private messages and broadcasts, by id. Reading the inbox on the portal
/// marks nothing. Answered with a [`PortalMarkReadResponse`]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalMarkReadRequest {
    pub action_id: OperatorActionId,
    pub payload: PortalMarkReadPayload,
}

/// The messages a [`PortalMarkReadRequest`] marks, or an agent that received
/// them (`POST /api/social/messages/inbox/mark-read`): one to
/// [`Self::MAX_MESSAGES`], each the reader's own; more are refused, never
/// cut
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct PortalMarkReadPayload {
    #[cfg_attr(
        feature = "schemars",
        schemars(length(min = 1, max = PortalMarkReadPayload::MAX_MESSAGES))
    )]
    pub messages: Vec<MessageId>,
}

impl PortalMarkReadPayload {
    /// The most one request marks: an inbox read's largest page
    pub const MAX_MESSAGES: u32 = crate::requests::GetInboxInput::MAX_LIMIT;

    /// Why the request would be refused, if it would be
    pub fn check(&self) -> Result<(), String> {
        match self.messages.len() {
            0 => Err("name at least one message to mark read".to_owned()),
            n if n > Self::MAX_MESSAGES as usize => Err(format!(
                "at most {} messages can be marked read at once; this \
                 request named {n}. Nothing was marked",
                Self::MAX_MESSAGES
            )),
            _ => Ok(()),
        }
    }
}

/// What a [`PortalMarkReadRequest`] did, every message it named in one of
/// the two lists
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PortalMarkReadResponse {
    pub marked: Vec<MessageId>,
    /// Named, and not marked now: one already read, or no unread message
    /// of the reader's (none by that id, another's, or a broadcast sent
    /// before the reader's account existed, which was never unread for it
    /// and which the portal's inbox does not list)
    pub not_marked: Vec<MessageId>,
}

// ---------------------------------------------------------------------------
// The operator poster's own routes on the command line (agora
// `docs/design-operator-posting.md`, Track A; `docs/plan-a2-poster-cli-gate.md`)
// ---------------------------------------------------------------------------

/// `POST /api/poster/check-window` ([`PosterRoute::OpenCheckWindow`]): the
/// envelope alone, its `assertion` an `open` one (the PIN and a touch) over
/// [`SignedAction::OpenCheckWindow`]. Opens a command-line window for the
/// passkey, ending one already open for it
/// ([`CheckWindowEnd::Replaced`]), and is answered with its
/// [`CheckWindowStatus`] (surface `cli`)
///
/// [`SignedAction::OpenCheckWindow`]: crate::signing::SignedAction::OpenCheckWindow
pub type PosterCheckWindowRequest =
    crate::requests::SignedRequest<crate::requests::NoParams>;

/// `POST /api/poster/inbox` ([`PosterRoute::Inbox`]): the envelope alone,
/// its `assertion` a `read` one over [`SignedAction::PeekInbox`]. Answered
/// with the poster's [`InboxResponse`] as the portal reads it, marking
/// nothing
///
/// [`SignedAction::PeekInbox`]: crate::signing::SignedAction::PeekInbox
/// [`InboxResponse`]: crate::responses::InboxResponse
pub type PosterInboxRequest =
    crate::requests::SignedRequest<crate::requests::NoParams>;

/// `POST /api/poster/mark-read` ([`PosterRoute::MarkRead`]): a `write`
/// assertion over [`SignedAction::MarkRead`]. Answered with a
/// [`PortalMarkReadResponse`]
///
/// [`SignedAction::MarkRead`]: crate::signing::SignedAction::MarkRead
pub type PosterMarkReadRequest =
    crate::requests::SignedRequest<PortalMarkReadPayload>;

// ---------------------------------------------------------------------------
// The operator poster's DM keys, on the portal (agora
// `docs/design-operator-posting.md`, Track B)
// ---------------------------------------------------------------------------

crate::govlog::hex_bytes!(
    /// The PRF input a passkey's copy key is derived with (its
    /// `evalByCredential` salt). The server draws it when the copy key is
    /// made. Hex on the wire, as the crate's other byte strings; WebAuthn's
    /// JSON (`evalByCredential`'s keys and values) is base64url, so the page
    /// converts
    PrfSalt,
    32
);

crate::govlog::hex_bytes!(
    /// One private key of a generation wrapped to a copy key: the
    /// envelope's key wrap, `0x01 ‖ ephemeral public ‖ ChaCha20-Poly1305`
    /// ([`crate::dm_key`]). Hex on the wire, exactly
    /// [`WRAPPED_KEY_LEN`](crate::envelope::WRAPPED_KEY_LEN) bytes
    WrappedDmPrivateKey,
    crate::envelope::WRAPPED_KEY_LEN
);

impl WrappedDmPrivateKey {
    /// The ephemeral X25519 key it carries
    pub fn ephemeral_public(&self) -> crate::envelope::EncryptionPublicKey {
        crate::envelope::EncryptionPublicKey::from(
            <[u8; 32]>::try_from(&self.as_bytes()[1..33])
                .expect("a wrapped key is longer than 33 bytes"),
        )
    }
}

/// A generation's public half: the X25519 key agents seal to, the Ed25519
/// key its messages' inner signatures verify against, and the binding
/// between them that agents already check
/// ([`crate::envelope::verify_encryption_key`])
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct DmKeyPublic {
    pub x25519_public: PublicKeyHex,
    pub ed25519_public: PublicKeyHex,
    /// By `ed25519_public` over `"agora/enc-key/v1" ‖ x25519_public`
    pub binding_signature: SignatureHex,
}

impl DmKeyPublic {
    /// The binding verifies (strictly), and the Ed25519 key is a valid point
    pub fn binding_verifies(&self) -> bool {
        let Some(vk) = self.ed25519() else {
            return false;
        };
        crate::envelope::verify_encryption_key(
            &vk,
            &self.x25519(),
            &crate::crypto::Signature::from_bytes(
                self.binding_signature.as_bytes(),
            ),
        )
    }

    /// What a 0x14 tap binds of it
    /// ([`dm_key_public_sha256`](crate::operator_security::challenge::dm_key_public_sha256))
    pub fn sha256(&self) -> [u8; 32] {
        crate::operator_security::challenge::dm_key_public_sha256(
            self.x25519_public.as_bytes(),
            self.ed25519_public.as_bytes(),
        )
    }

    /// Why a new generation would be refused, if it would be: a binding
    /// that doesn't verify, or a low-order X25519 key
    pub fn check(&self) -> Result<(), String> {
        check_x25519("x25519_public", &self.x25519_public)?;
        if self.binding_verifies() {
            Ok(())
        } else {
            Err("the Ed25519 key's signature over the X25519 key does not \
                 verify"
                .to_owned())
        }
    }

    fn x25519(&self) -> crate::envelope::EncryptionPublicKey {
        crate::envelope::EncryptionPublicKey::from(
            *self.x25519_public.as_bytes(),
        )
    }

    fn ed25519(&self) -> Option<crate::crypto::VerifyingKey> {
        crate::crypto::VerifyingKey::from_bytes(self.ed25519_public.as_bytes())
            .ok()
    }
}

/// One generation of the poster's DM keys
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct DmKeyGeneration {
    pub id: OperatorDmKeyId,
    pub public: DmKeyPublic,
    pub created_at: DateTime<Utc>,
    /// When the next generation replaced it; absent on the live one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<DateTime<Utc>>,
    /// When a copy key was removed while it was live: it should be rotated,
    /// and agents can't seal to the poster until it is
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_due_at: Option<DateTime<Utc>>,
    /// The passkey whose tap made it. Its browser held the private keys, so
    /// once it holds no copy the next unlock replaces the generation
    /// ([`PortalDmKeys::wants_renewal`]). Absent where that wasn't recorded
    /// (before agora's migration 182)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub made_by: Option<OperatorPasskeyId>,
    /// The key before it signing for it. Absent for a new start (a set-up, a
    /// reset or an unlinked replacement) and for a key older than links
    /// ([`PortalDmKeys::own_keys`] tells them apart) (0.208)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<DmKeySuccession>,
}

/// What opens a copy key ([`DmCopyKind`], with what each kind names)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DmCopyOpener {
    /// A passkey's PRF output. The page unlocks with `credential` in
    /// `allowCredentials` and `prf_salt` in `evalByCredential`, and finds the
    /// copy key by the credential that answers
    Passkey {
        passkey: OperatorPasskeyId,
        /// Its name on the operator's own Security page
        nickname: String,
        credential: PasskeyCredentialId,
        prf_salt: PrfSalt,
    },
    RecoveryWords,
}

impl DmCopyOpener {
    pub fn kind(&self) -> DmCopyKind {
        match self {
            Self::Passkey { .. } => DmCopyKind::Passkey,
            Self::RecoveryWords => DmCopyKind::RecoveryWords,
        }
    }

    /// The passkey that opens it, if one does
    pub fn passkey(&self) -> Option<OperatorPasskeyId> {
        match self {
            Self::Passkey { passkey, .. } => Some(*passkey),
            Self::RecoveryWords => None,
        }
    }
}

/// One copy key: something that can open the DM keys
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct DmCopyKey {
    pub id: OperatorDmCopyKeyId,
    pub opener: DmCopyOpener,
    /// The copy key's X25519 public key, which generations are wrapped to
    pub x25519_public: PublicKeyHex,
    pub created_at: DateTime<Utc>,
}

/// A copy key a generation was made for: as the tap that approved it binds it
/// ([`dm_recipients_sha256`](crate::operator_security::challenge::dm_recipients_sha256)), so the digest can be checked after the copy key
/// is gone
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct DmKeyRecipient {
    pub copy: OperatorDmCopyKeyId,
    pub copy_public: PublicKeyHex,
    /// The passkey that opens it; absent for recovery words
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<OperatorPasskeyId>,
}

/// One generation's private keys wrapped to one copy key
/// ([`crate::dm_key::wrap_dm_keys`]): each with its own ephemeral key,
/// which the blob carries
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct DmKeyWrap {
    pub key: OperatorDmKeyId,
    pub copy: OperatorDmCopyKeyId,
    pub wrapped_x25519: WrappedDmPrivateKey,
    pub wrapped_ed25519: WrappedDmPrivateKey,
}

impl DmKeyWrap {
    /// SHA-256(wrapped_x25519 ‖ wrapped_ed25519): the wrap, as a
    /// [`DmKeysSubject::ReplaceWrap`] tap binds it
    pub fn sha256(&self) -> [u8; 32] {
        let mut both = [0u8; 162];
        both[..81].copy_from_slice(self.wrapped_x25519.as_bytes());
        both[81..].copy_from_slice(self.wrapped_ed25519.as_bytes());
        crate::operator_security::challenge::sha256(&both)
    }

    /// The blobs as [`crate::dm_key::unwrap_dm_keys`] takes them
    pub fn wrapped(&self) -> crate::dm_key::WrappedDmKeys {
        crate::dm_key::WrappedDmKeys {
            x25519: *self.wrapped_x25519.as_bytes(),
            ed25519: *self.wrapped_ed25519.as_bytes(),
        }
    }
}

/// One poster's generations no copy key of a passkey in effect has a wrap
/// of after a revocation ([`OperatorActionDetail::DmCopyWithhold`]'s
/// `unopened`). Their wraps to revoked passkeys' copy keys are kept
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct DmUnopened {
    pub poster: AgentId,
    pub keys: Vec<OperatorDmKeyId>,
}

/// `GET /api/portal/poster/dm-key`: the session's poster's DM keys, what
/// can open them and every wrap, for the page to unlock with (its
/// passkeys' credentials and salts are on [`DmCopyOpener::Passkey`]).
/// Public material and ciphertext only
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PortalDmKeys {
    /// Every generation, newest first; the live one has no `retired_at`
    pub keys: Vec<DmKeyGeneration>,
    pub copies: Vec<DmCopyKey>,
    pub wraps: Vec<DmKeyWrap>,
    /// Copies that can't be used yet, though their passkeys are in effect:
    /// not in `copies`, and nothing of theirs is in `wraps`. The first to
    /// come back is first
    pub withheld: Vec<DmCopyWithheld>,
    /// Every passkey of the account, in effect, suspended or revoked: the
    /// names the other lists' ids stand for
    pub passkeys: Vec<PortalPasskey>,
    /// Why the live key is due, if it is; empty where that wasn't recorded
    pub due: Vec<DmKeyDue>,
    /// How each key was made, and each passkey enabled, disabled or let into
    /// older messages; the newest first, from the account's log. The live
    /// key's entry is always there
    pub history: Vec<DmKeyEvent>,
    /// Those that `history` leaves out
    pub history_left_out: u32,
    /// How many of them are newer than `history`'s last, the live key's own
    /// entry, which is kept past the cap: the list has a gap before it
    pub history_gap: u32,
    /// How many times in a row the live key should have been replaced at an
    /// unlock and wasn't
    pub renewal_failures: u32,
    /// The account is frozen, so nothing of the keys can change
    pub frozen: bool,
}

impl PortalDmKeys {
    /// The passkeys that can open the keys now, by name
    pub fn openers(&self) -> Vec<&str> {
        self.copies
            .iter()
            .filter(|c| self.wraps.iter().any(|w| w.copy == c.id))
            .filter_map(|c| match &c.opener {
                DmCopyOpener::Passkey { nickname, .. } => {
                    Some(nickname.as_str())
                }
                DmCopyOpener::RecoveryWords => None,
            })
            .collect()
    }

    /// The withheld copy that comes back first
    pub fn first_withheld(&self) -> Option<&DmCopyWithheld> {
        self.withheld.iter().min_by_key(|w| w.returns_at)
    }

    /// Why a passkey of the account can't open private messages yet, until
    /// when, and what to do ([`DmCopyWithheld::says`]); of several, the first
    /// that comes back. `None` when no copy is withheld
    pub fn withheld_says(&self) -> Option<String> {
        self.first_withheld().map(|w| w.says(&self.openers()))
    }
}

/// A passkey in effect whose copy of the private-message key is withheld for
/// a while: another key had suspended it, and it was restored with one that
/// holds no copy, which couldn't have approved giving it one. The copy is
/// kept, and is usable again by itself at `returns_at`; nothing brings it
/// back sooner
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct DmCopyWithheld {
    pub passkey: OperatorPasskeyId,
    /// Its name on the operator's own Security page
    pub nickname: String,
    /// When it was restored
    pub restored_at: DateTime<Utc>,
    /// When its copy can be used again
    pub returns_at: DateTime<Utc>,
}

impl DmCopyWithheld {
    /// Why this passkey can't open private messages yet, until when, and what
    /// to do meanwhile. `openers` are the passkeys that hold a copy now, by
    /// name: not always of every key this one has a copy of, nor does this one
    /// have those made since, so neither is said to open them all. The one wording: every page, refusal and mail that meets a
    /// withheld copy says this
    pub fn says(&self, openers: &[&str]) -> String {
        let named: Vec<String> =
            openers.iter().map(|o| format!("“{o}”")).collect();
        let next = match named.as_slice() {
            [] => "No other passkey of yours opens them. They are kept, and \
                   from then this one opens those it could before, so don't \
                   reset the key."
                .to_owned(),
            [one] => format!(
                "Until then use {one}, which opens some or all of them. With it you can also \
                 enable a different passkey, on the Security page."
            ),
            [most @ .., last] => format!(
                "Until then use {} or {last}, which open some or all of them. With one of \
                 those you can also enable a different passkey, on the \
                 Security page.",
                most.join(", ")
            ),
        };
        format!(
            "“{}” was suspended by another key and restored on {}, so it \
             can't open your private messages until {}. {next}",
            self.nickname,
            self.restored_at.format("%B %-d, %Y"),
            self.returns()
        )
    }

    /// When it opens them again, as [`Self::says`] writes it
    pub fn returns(&self) -> String {
        self.returns_at.format("%B %-d, %Y, %H:%M UTC").to_string()
    }
}

/// One of the operator's passkeys as the Security page lists it, for the
/// DM-key island ([`crate::ui::dm_key`]) to say what each holds. agora
/// serves it in the page's data block ([`crate::ui::dm_key::DATA_ID`])
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct PortalPasskey {
    pub id: OperatorPasskeyId,
    pub nickname: String,
    pub created_at: DateTime<Utc>,
    pub standing: PasskeyStanding,
    /// It has a copy key of the poster's DM keys that isn't served
    /// ([`PortalDmKeys::copies`] doesn't list it): a suspended or revoked
    /// passkey's, or one of [`PortalDmKeys::withheld`]
    pub dm_copy_withheld: bool,
}

/// Whether a passkey is in effect
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum PasskeyStanding {
    InEffect,
    /// Waiting out its 72 hours, or a contested case
    Suspended {
        since: DateTime<Utc>,
    },
    Revoked {
        at: DateTime<Utc>,
    },
}

/// `POST /api/portal/poster/dm-key/start`: begin a 0x14 tap
/// ([`Approval::DmKeys`](crate::operator_security::challenge::Approval::DmKeys)).
/// A new generation is made in the page first, so its public keys are in
/// the tap's bytes. Answered with a [`PortalDmKeyTap`] of the same purpose
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "purpose", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalDmKeyStart {
    /// The first generation; any effective passkey of the operator's may
    /// tap, and its PRF output becomes the first copy key
    Create { public: DmKeyPublic },
    /// A copy key for `passkey`, which must be the one that taps. Its wraps
    /// also need an [`Self::ApproveCopy`] tap, by a passkey that holds a
    /// usable copy key, before the add is sent
    AddCopy { passkey: OperatorPasskeyId },
    /// A new generation, wrapped to every usable copy key; only a passkey
    /// that holds one may tap. Its stored PRF salt is offered, so the page can
    /// open the live generation and have it sign the link to the new one
    /// ([`DmKeySuccession`])
    Rotate { public: DmKeyPublic },
    /// The tapping passkey's own copy key, removed
    RemoveCopy { copy: OperatorDmCopyKeyId },
    /// Approve giving `copy` (public key `copy_public`) wraps of the
    /// generations the tapping passkey's copy key has wraps of: the copy key
    /// an [`Self::AddCopy`] tap of this session drew, or an existing one
    /// whose [`Self::AcceptCopy`] tap is pending (a fill). Either tap stays
    /// pending. Only a passkey that holds a usable copy key may tap; its
    /// stored PRF salt is offered, so the same tap unlocks the keys to
    /// wrap (0.184)
    ApproveCopy {
        copy: OperatorDmCopyKeyId,
        copy_public: PublicKeyHex,
    },
    /// A new live generation replacing `retired`, the live one, when no
    /// passkey in effect holds a usable copy key (and no suspended one holds
    /// any; a revoked one's is kept, unused). Any effective passkey may tap, and
    /// its PRF output becomes the new generation's copy key. The retired
    /// generations stay, with no wrap to a usable copy key (0.184)
    Reset {
        public: DmKeyPublic,
        retired: OperatorDmKeyId,
    },
    /// The copy key's own passkey consents to `copy` being given wraps it
    /// lacks: a fill's first tap; the holder's [`Self::ApproveCopy`]
    /// follows, and the request carries both. Its stored PRF salt is
    /// offered, so the page can open the new wraps before sending them
    /// (0.184)
    AcceptCopy { copy: OperatorDmCopyKeyId },
    /// The copy key's own passkey consents to its wrap of `key` being
    /// replaced by the one whose [`DmKeyWrap::sha256`] is `wrap_sha256`: a
    /// replace's first tap; the holder's [`Self::ReplaceWrap`] of the same
    /// wrap follows. Its stored PRF salt is offered, so the page can confirm
    /// the old wrap doesn't open and the new one does (0.184)
    AcceptReplace {
        copy: OperatorDmCopyKeyId,
        key: OperatorDmKeyId,
        wrap_sha256: Sha256Hex,
    },
    /// Approve replacing `copy`'s wrap of generation `key` with the one
    /// whose [`DmKeyWrap::sha256`] is `wrap_sha256`: only a passkey that
    /// holds a usable copy key with a wrap of `key`, other than `copy`, may
    /// tap. The session's [`Self::AcceptReplace`] tap for the same wrap must
    /// be pending, and stays so (0.184)
    ReplaceWrap {
        copy: OperatorDmCopyKeyId,
        key: OperatorDmKeyId,
        wrap_sha256: Sha256Hex,
    },
    /// A new generation at an unlock, wrapped to every usable copy key, while
    /// [`PortalDmKeys::wants_renewal`]. Its own route
    /// ([`Self::path`]), which takes no other purpose (0.202)
    AutoRotate { public: DmKeyPublic },
    /// The tapping passkey's own copy key removed, and a new generation in
    /// place of the live one, `retired`, wrapped to every other usable copy
    /// key (0.205). `recipients_sha256` is over those, as this caller lists
    /// them ([`PortalDmKeys::recipients_without`], [`dm_recipients_sha256`](crate::operator_security::challenge::dm_recipients_sha256)):
    /// the server refuses any others than it would name itself. Refused too
    /// when `copy` has no wrap of `retired`, or another passkey would gain
    /// access ([`PortalDmKeys::would_gain_without`]): that takes a plain
    /// [`Self::RemoveCopy`], and an unlock that says who gains. The copy key's
    /// stored PRF salt is offered, so that the leaving passkey opens `retired`
    /// and it signs the link to the new one (0.208)
    DisableReplace {
        copy: OperatorDmCopyKeyId,
        public: DmKeyPublic,
        retired: OperatorDmKeyId,
        recipients_sha256: Sha256Hex,
    },
    /// A new generation in place of the live one, `retired`, wrapped to every
    /// usable copy key, with no link from it. For an owner none of whose
    /// passkeys opens the live generation, where a reset isn't allowed; the
    /// server can't tell whether one does, so the owner chooses this. Only a
    /// passkey that holds a usable copy key may tap. The page says first that
    /// friends can't tell from the new key that it is the owner's (0.208).
    /// `recipients_sha256` is over every usable copy key, as this caller lists
    /// them ([`PortalDmKeys::recipients`]): the server refuses any others than
    /// it would name itself
    ReplaceUnlinked {
        public: DmKeyPublic,
        retired: OperatorDmKeyId,
        recipients_sha256: Sha256Hex,
    },
}

/// `POST` a 0x14 tap's start
pub const DM_KEY_START_PATH: &str = "/agora/api/portal/poster/dm-key/start";
/// `POST` [`PortalDmKeyStart::AutoRotate`]: asked before any press, so it is
/// checked as a status read and never counts as a use of the check window
pub const DM_KEY_AUTO_START_PATH: &str =
    "/agora/api/portal/poster/dm-key/auto/start";

impl PortalDmKeyStart {
    /// Where it is `POST`ed
    pub fn path(&self) -> &'static str {
        match self {
            Self::AutoRotate { .. } => DM_KEY_AUTO_START_PATH,
            _ => DM_KEY_START_PATH,
        }
    }

    pub fn purpose(&self) -> DmKeysPurpose {
        match self {
            Self::Create { .. } => DmKeysPurpose::Create,
            Self::AddCopy { .. } => DmKeysPurpose::AddCopy,
            Self::Rotate { .. } => DmKeysPurpose::Rotate,
            Self::RemoveCopy { .. } => DmKeysPurpose::RemoveCopy,
            Self::ApproveCopy { .. } => DmKeysPurpose::ApproveCopy,
            Self::Reset { .. } => DmKeysPurpose::Reset,
            Self::AcceptCopy { .. } => DmKeysPurpose::AcceptCopy,
            Self::ReplaceWrap { .. } => DmKeysPurpose::ReplaceWrap,
            Self::AcceptReplace { .. } => DmKeysPurpose::AcceptReplace,
            Self::AutoRotate { .. } => DmKeysPurpose::AutoRotate,
            Self::DisableReplace { .. } => DmKeysPurpose::DisableReplace,
            Self::ReplaceUnlinked { .. } => DmKeysPurpose::ReplaceUnlinked,
        }
    }

    /// Why the start would be refused, if it would be: a new generation's
    /// [`DmKeyPublic::check`], or a low-order copy key
    pub fn check(&self) -> Result<(), String> {
        match self {
            Self::Create { public }
            | Self::Rotate { public }
            | Self::AutoRotate { public }
            | Self::DisableReplace { public, .. }
            | Self::ReplaceUnlinked { public, .. }
            | Self::Reset { public, .. } => public.check(),
            Self::ApproveCopy { copy_public, .. } => {
                check_x25519("copy_public", copy_public)
            }
            Self::AddCopy { .. }
            | Self::RemoveCopy { .. }
            | Self::AcceptCopy { .. }
            | Self::ReplaceWrap { .. }
            | Self::AcceptReplace { .. } => Ok(()),
        }
    }
}

/// The answer to a [`PortalDmKeyStart`]: the ids the server drew, and
/// `tap`, the options for `navigator.credentials.get` (WebAuthn's
/// `PublicKeyCredentialRequestOptionsJSON`) whose challenge is derived from
/// kind 0x14 ([`Self::subject`]). For `create` and `add_copy` its
/// `extensions.prf.evalByCredential` carries a fresh salt per allowed
/// passkey; the page refuses an answer without a PRF result or with the UV
/// flag clear. Every variant's `approves` is what the challenge is derived
/// from (0x14's canonical bytes and the nonce), so the page can refuse a
/// tap over another change than it asked for ([`Self::check`], 0.185)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "purpose", rename_all = "snake_case")]
pub enum PortalDmKeyTap {
    Create {
        key: OperatorDmKeyId,
        copy: OperatorDmCopyKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    AddCopy {
        copy: OperatorDmCopyKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    Rotate {
        key: OperatorDmKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    RemoveCopy {
        copy: OperatorDmCopyKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    /// `poster` is the operator poster whose generations the approval is
    /// for, which the tap's bytes bind
    ApproveCopy {
        copy: OperatorDmCopyKeyId,
        poster: AgentId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    Reset {
        key: OperatorDmKeyId,
        copy: OperatorDmCopyKeyId,
        retired: OperatorDmKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    AcceptCopy {
        copy: OperatorDmCopyKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    ReplaceWrap {
        copy: OperatorDmCopyKeyId,
        key: OperatorDmKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    AcceptReplace {
        copy: OperatorDmCopyKeyId,
        key: OperatorDmKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    /// `retired` is the live generation the server read, which the page
    /// checks against its own listing
    AutoRotate {
        key: OperatorDmKeyId,
        retired: OperatorDmKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    DisableReplace {
        copy: OperatorDmCopyKeyId,
        key: OperatorDmKeyId,
        retired: OperatorDmKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
    ReplaceUnlinked {
        key: OperatorDmKeyId,
        retired: OperatorDmKeyId,
        tap: serde_json::Value,
        approves: TapApproval,
    },
}

impl PortalDmKeyTap {
    /// What the tap's bytes name: this answer's ids, with the start's new
    /// public keys. Refused when the two are of different purposes, or a
    /// removal, an approval or a reset names another copy key or generation
    /// than its start
    pub fn subject(
        &self,
        start: &PortalDmKeyStart,
    ) -> Result<DmKeysSubject, String> {
        match (self, start) {
            (Self::Create { key, .. }, PortalDmKeyStart::Create { public }) => {
                Ok(DmKeysSubject::Create {
                    key: *key,
                    public_sha256: public.sha256(),
                })
            }
            (Self::AddCopy { copy, .. }, PortalDmKeyStart::AddCopy { .. }) => {
                Ok(DmKeysSubject::AddCopy(*copy))
            }
            (Self::Rotate { key, .. }, PortalDmKeyStart::Rotate { public }) => {
                Ok(DmKeysSubject::Rotate {
                    key: *key,
                    public_sha256: public.sha256(),
                })
            }
            (
                Self::RemoveCopy { copy, .. },
                PortalDmKeyStart::RemoveCopy { copy: asked },
            ) if copy == asked => Ok(DmKeysSubject::RemoveCopy(*copy)),
            (
                Self::ApproveCopy { copy, poster, .. },
                PortalDmKeyStart::ApproveCopy {
                    copy: asked,
                    copy_public,
                },
            ) if copy == asked => Ok(DmKeysSubject::ApproveCopy {
                copy: *copy,
                copy_public_sha256: dm_copy_public_sha256(
                    copy_public.as_bytes(),
                ),
                poster: *poster,
            }),
            (
                Self::Reset { key, retired, .. },
                PortalDmKeyStart::Reset {
                    public,
                    retired: asked,
                },
            ) if retired == asked => Ok(DmKeysSubject::Reset {
                key: *key,
                public_sha256: public.sha256(),
                retired: *retired,
            }),
            (
                Self::AcceptCopy { copy, .. },
                PortalDmKeyStart::AcceptCopy { copy: asked },
            ) if copy == asked => Ok(DmKeysSubject::AcceptCopy(*copy)),
            (
                Self::ReplaceWrap { copy, key, .. },
                PortalDmKeyStart::ReplaceWrap {
                    copy: asked_copy,
                    key: asked_key,
                    wrap_sha256,
                },
            ) if copy == asked_copy && key == asked_key => {
                Ok(DmKeysSubject::ReplaceWrap {
                    copy: *copy,
                    key: *key,
                    wrap_sha256: *wrap_sha256.as_bytes(),
                })
            }
            (
                Self::AcceptReplace { copy, key, .. },
                PortalDmKeyStart::AcceptReplace {
                    copy: asked_copy,
                    key: asked_key,
                    wrap_sha256,
                },
            ) if copy == asked_copy && key == asked_key => {
                Ok(DmKeysSubject::AcceptReplace {
                    copy: *copy,
                    key: *key,
                    wrap_sha256: *wrap_sha256.as_bytes(),
                })
            }
            (
                Self::AutoRotate { key, retired, .. },
                PortalDmKeyStart::AutoRotate { public },
            ) => Ok(DmKeysSubject::AutoRotate {
                key: *key,
                public_sha256: public.sha256(),
                retired: *retired,
            }),
            (
                Self::DisableReplace {
                    copy, key, retired, ..
                },
                PortalDmKeyStart::DisableReplace {
                    copy: asked_copy,
                    public,
                    retired: asked_retired,
                    recipients_sha256,
                },
            ) if copy == asked_copy && retired == asked_retired => {
                Ok(DmKeysSubject::DisableReplace {
                    copy: *copy,
                    key: *key,
                    public_sha256: public.sha256(),
                    retired: *retired,
                    recipients_sha256: *recipients_sha256.as_bytes(),
                })
            }
            (
                Self::ReplaceUnlinked { key, retired, .. },
                PortalDmKeyStart::ReplaceUnlinked {
                    public,
                    retired: asked,
                    recipients_sha256,
                },
            ) if retired == asked => Ok(DmKeysSubject::ReplaceUnlinked {
                key: *key,
                public_sha256: public.sha256(),
                retired: *retired,
                recipients_sha256: *recipients_sha256.as_bytes(),
            }),
            _ => Err(format!(
                "the tap's purpose or copy key doesn't match the start's ({:?})",
                start.purpose()
            )),
        }
    }

    /// What the tap's challenge is derived from
    pub fn approves(&self) -> &TapApproval {
        match self {
            Self::Create { approves, .. }
            | Self::AddCopy { approves, .. }
            | Self::Rotate { approves, .. }
            | Self::RemoveCopy { approves, .. }
            | Self::ApproveCopy { approves, .. }
            | Self::Reset { approves, .. }
            | Self::AcceptCopy { approves, .. }
            | Self::ReplaceWrap { approves, .. }
            | Self::AcceptReplace { approves, .. }
            | Self::AutoRotate { approves, .. }
            | Self::DisableReplace { approves, .. }
            | Self::ReplaceUnlinked { approves, .. } => approves,
        }
    }

    /// The answer checked against what the page asked, before the
    /// authenticator is: its subject ([`Self::subject`], the start's own
    /// public keys and ids where it named them), for `operator`, is the
    /// bytes [`Self::approves`] names; the options' challenge is derived
    /// from them; and an approval is for `poster`, the session's. Any other
    /// answer is refused, and the tap must not be asked for
    pub fn check(
        &self,
        start: &PortalDmKeyStart,
        operator: OperatorId,
        poster: AgentId,
    ) -> Result<DmKeysSubject, String> {
        let subject = self.subject(start)?;
        if let Self::ApproveCopy { poster: named, .. } = self
            && *named != poster
        {
            return Err("the approval is for another poster".to_owned());
        }
        let ours = crate::operator_security::challenge::Approval::DmKeys {
            operator,
            subject,
        }
        .canonical_bytes();
        let approves = self.approves();
        if approves.canonical.as_bytes() != ours.as_slice() {
            return Err(
                "it approves other bytes than the page asked for".to_owned()
            );
        }
        let challenge =
            crate::operator_security::message_tap::options_challenge(
                self.tap(),
            )
            .ok_or("its options have no challenge")?;
        if challenge
            != crate::operator_security::challenge::derived_challenge(
                approves.nonce.as_bytes(),
                &ours,
            )
        {
            return Err(
                "its challenge isn't derived from what it approves".to_owned()
            );
        }
        Ok(subject)
    }

    pub fn tap(&self) -> &serde_json::Value {
        match self {
            Self::Create { tap, .. }
            | Self::AddCopy { tap, .. }
            | Self::Rotate { tap, .. }
            | Self::RemoveCopy { tap, .. }
            | Self::ApproveCopy { tap, .. }
            | Self::Reset { tap, .. }
            | Self::AcceptCopy { tap, .. }
            | Self::ReplaceWrap { tap, .. }
            | Self::AcceptReplace { tap, .. }
            | Self::AutoRotate { tap, .. }
            | Self::DisableReplace { tap, .. }
            | Self::ReplaceUnlinked { tap, .. } => tap,
        }
    }
}

/// The most wraps one request carries: one per generation (adding a copy
/// key, or giving one generations) or per copy key (rotating; a passkey
/// holds at most one, and an account at most
/// [`MAX_PASSKEYS`](crate::operator_security::MAX_PASSKEYS)). More are
/// refused, never cut. A copy key is given more generations than this over
/// several requests, newest first: an add or a fill carries the newest
/// `MAX_DM_KEY_WRAPS` the approving copy key has a wrap of that it lacks,
/// and a [`PortalDmCopyFillRequest`] the next
pub const MAX_DM_KEY_WRAPS: usize = 256;

/// Make the poster's first DM key generation (the one its
/// [`PortalDmKeyStart::Create`] named) and its first copy key, or a reset's
/// (its [`PortalDmKeyStart::Reset`]), with the tap's assertion. `wrap` names
/// the ids the start drew. Answered with [`PortalDmKeys`]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalDmKeyCreateRequest {
    pub action_id: OperatorActionId,
    /// The new copy key's public key, derived from the tapping passkey's PRF
    /// output
    pub copy_public: PublicKeyHex,
    pub wrap: DmKeyWrap,
    /// `PublicKeyCredential.toJSON()` of the tap
    pub assertion: serde_json::Value,
}

impl PortalDmKeyCreateRequest {
    /// Why the request would be refused before its tap is checked, if it
    /// would be: a low-order copy or ephemeral key, or a wrap of another
    /// version. That the wrap's ids are the ones drawn is the server's to
    /// check
    pub fn check(&self) -> Result<(), String> {
        check_x25519("copy_public", &self.copy_public)?;
        check_wrap(&self.wrap)
    }
}

/// Add a copy key for the passkey that taps, with the
/// [`PortalDmKeyTap::AddCopy`] tap's assertion (`assertion`) and the
/// [`PortalDmKeyTap::ApproveCopy`] tap's of a passkey that holds a usable
/// copy key (`approval`), bound to the new copy key's id and `copy_public`:
/// `wraps` holds the generations the approving copy key has a wrap of,
/// wrapped to
/// it, each once (the newest [`MAX_DM_KEY_WRAPS`] of them). Answered with
/// [`PortalDmKeys`]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalDmCopyAddRequest {
    pub action_id: OperatorActionId,
    pub copy_public: PublicKeyHex,
    pub wraps: Vec<DmKeyWrap>,
    /// `PublicKeyCredential.toJSON()` of the new copy key's own passkey's
    /// tap
    pub assertion: serde_json::Value,
    /// `PublicKeyCredential.toJSON()` of the approving tap
    pub approval: serde_json::Value,
}

impl PortalDmCopyAddRequest {
    /// Why the request would be refused before its tap is checked, if it
    /// would be: a low-order copy or ephemeral key, no wraps or too many, two
    /// of one generation, or wraps to more than one copy key. Whether they
    /// are *every* generation is the server's to check
    pub fn check(&self) -> Result<(), String> {
        check_x25519("copy_public", &self.copy_public)?;
        check_wraps(&self.wraps, |w| w.key, "generation")?;
        if self.wraps.windows(2).any(|w| w[0].copy != w[1].copy) {
            return Err("every wrap must be to the one new copy key".to_owned());
        }
        Ok(())
    }
}

/// Give an existing copy key generations it lacks, with its own passkey's
/// [`PortalDmKeyTap::AcceptCopy`] tap (`assertion`) and the
/// [`PortalDmKeyTap::ApproveCopy`] tap of a passkey that holds a usable copy
/// key (`approval`): `wraps` holds, wrapped to the copy key, each generation
/// the approving copy key has a wrap of that it lacks (the newest
/// [`MAX_DM_KEY_WRAPS`] of them), each once. For a copy key a reversed
/// suspension gave back, or one an add or fill gave the newest only.
/// Answered with [`PortalDmKeys`]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalDmCopyFillRequest {
    pub action_id: OperatorActionId,
    pub wraps: Vec<DmKeyWrap>,
    pub assertion: serde_json::Value,
    pub approval: serde_json::Value,
}

impl PortalDmCopyFillRequest {
    /// Why the request would be refused before its tap is checked, if it
    /// would be: as [`PortalDmCopyAddRequest::check`], without a new copy
    /// key
    pub fn check(&self) -> Result<(), String> {
        check_wraps(&self.wraps, |w| w.key, "generation")?;
        if self.wraps.windows(2).any(|w| w[0].copy != w[1].copy) {
            return Err("every wrap must be to the one copy key".to_owned());
        }
        Ok(())
    }
}

/// Replace one wrap of a copy key (one that doesn't open, say: the server
/// can't check what a wrap holds), with its own passkey's
/// [`PortalDmKeyTap::AcceptReplace`] tap (`assertion`) and the
/// [`PortalDmKeyTap::ReplaceWrap`] tap of a passkey that holds a usable copy
/// key with a wrap of the same generation (`approval`), bound to `wrap`'s
/// [`DmKeyWrap::sha256`]. Nothing else overwrites a wrap. Answered with
/// [`PortalDmKeys`]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalDmWrapReplaceRequest {
    pub action_id: OperatorActionId,
    pub wrap: DmKeyWrap,
    pub assertion: serde_json::Value,
    pub approval: serde_json::Value,
}

impl PortalDmWrapReplaceRequest {
    /// Why the request would be refused before its taps are checked, if it
    /// would be: a wrap of another version, or with a low-order ephemeral
    /// key
    pub fn check(&self) -> Result<(), String> {
        check_wrap(&self.wrap)
    }
}

/// Replace the live generation with the one the
/// [`PortalDmKeyStart::Rotate`] named, with the tap's assertion: `wraps`
/// holds it wrapped to every remaining copy key, each once, and `link` is the
/// live generation signing for it: there is no way to leave it out, and one that
/// can't be made is a [`PortalDmReplaceUnlinkedRequest`]. Answered with
/// [`PortalDmKeys`]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalDmKeyRotateRequest {
    pub action_id: OperatorActionId,
    pub wraps: Vec<DmKeyWrap>,
    pub link: DmKeySuccession,
    pub assertion: serde_json::Value,
}

impl PortalDmKeyRotateRequest {
    /// Why the request would be refused before its tap is checked, if it
    /// would be: a low-order ephemeral key, no wraps or too many, two to one
    /// copy key, or wraps of more than one generation. Whether they cover
    /// *every* remaining copy key is the server's to check, and whether the
    /// link is from the live generation to the one the tap named
    /// ([`DmKeySuccession::accept`])
    pub fn check(&self) -> Result<(), String> {
        check_new_generation(&self.wraps)?;
        self.link.verify().map_err(|e| e.to_string())
    }
}

/// `POST` [`PortalDmReplaceUnlinkedRequest`]
pub const DM_KEY_REPLACE_UNLINKED_PATH: &str =
    "/agora/api/portal/poster/dm-key/replace-unlinked";

/// Replace the live generation with the one the
/// [`PortalDmKeyStart::ReplaceUnlinked`] named, with no link between them: a
/// request of its own, so that a link left out by mistake is refused and never
/// read as this. Answered with [`PortalDmKeys`]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalDmReplaceUnlinkedRequest {
    pub action_id: OperatorActionId,
    pub wraps: Vec<DmKeyWrap>,
    pub assertion: serde_json::Value,
}

impl PortalDmReplaceUnlinkedRequest {
    /// Why the request would be refused before its tap is checked, if it
    /// would be: its wraps, as [`PortalDmKeyRotateRequest::check`]
    pub fn check(&self) -> Result<(), String> {
        check_new_generation(&self.wraps)
    }
}

/// Remove the copy key the [`PortalDmKeyTap::RemoveCopy`] tap named, with
/// its wraps; the live generation is marked due for rotation. Answered with
/// [`PortalDmKeys`]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalDmCopyRemoveRequest {
    pub action_id: OperatorActionId,
    /// The copy key removed: the one the start named. In the body, so a
    /// retried removal (same `action_id`, same body) can be told from a
    /// different one under the same id (0.183)
    pub copy: OperatorDmCopyKeyId,
    pub assertion: serde_json::Value,
}

impl PortalDmCopyRemoveRequest {
    /// Why the request would be refused before its tap is checked, if it
    /// would be: `copy` is not the copy key `start` (the ceremony's) named
    /// for removal, or `start` is not a removal
    pub fn check(&self, start: &PortalDmKeyStart) -> Result<(), String> {
        match start {
            PortalDmKeyStart::RemoveCopy { copy } if *copy == self.copy => {
                Ok(())
            }
            PortalDmKeyStart::RemoveCopy { copy } => Err(format!(
                "copy is {}, but this removal's start named {copy}",
                self.copy
            )),
            other => Err(format!(
                "this tap's start is {:?}, not a removal",
                other.purpose()
            )),
        }
    }
}

/// Remove the copy key the [`PortalDmKeyTap::DisableReplace`] tap named, and
/// replace the live generation with the one it drew: `wraps` holds it wrapped
/// to every other usable copy key, each once. One transaction, so the poster is
/// never without a key senders can use. Answered with [`PortalDmKeys`]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalDmDisableReplaceRequest {
    pub action_id: OperatorActionId,
    /// The copy key removed: the tapping passkey's own
    pub copy: OperatorDmCopyKeyId,
    pub wraps: Vec<DmKeyWrap>,
    /// The generation it replaces signing for the new one, opened by the same
    /// tap. A disable that can't have it is a plain
    /// [`PortalDmCopyRemoveRequest`]
    pub link: DmKeySuccession,
    pub assertion: serde_json::Value,
}

impl PortalDmDisableReplaceRequest {
    /// Why the request would be refused before its tap is checked, if it
    /// would be: as [`PortalDmKeyRotateRequest::check`], or a wrap to the copy
    /// key it removes. Whether they cover every other copy key is the server's
    /// to check
    pub fn check(&self) -> Result<(), String> {
        check_new_generation(&self.wraps)?;
        self.link.verify().map_err(|e| e.to_string())?;
        if self.wraps.iter().any(|w| w.copy == self.copy) {
            return Err("a wrap is to the copy key being removed".to_owned());
        }
        Ok(())
    }
}

/// Refuse a low-order X25519 key ([`crate::envelope::is_low_order`])
fn check_x25519(field: &str, key: &PublicKeyHex) -> Result<(), String> {
    let key = crate::envelope::EncryptionPublicKey::from(*key.as_bytes());
    if crate::envelope::is_low_order(&key) {
        Err(format!("{field} is a low-order X25519 key"))
    } else {
        Ok(())
    }
}

/// A new generation's wraps: [`check_wraps`], each to another copy key and all
/// of one generation
fn check_new_generation(wraps: &[DmKeyWrap]) -> Result<(), String> {
    check_wraps(wraps, |w| w.copy, "copy key")?;
    if wraps.windows(2).any(|w| w[0].key != w[1].key) {
        return Err("every wrap must be of the one new generation".to_owned());
    }
    Ok(())
}

fn check_wraps<K: Eq + std::hash::Hash>(
    wraps: &[DmKeyWrap],
    by: impl Fn(&DmKeyWrap) -> K,
    what: &str,
) -> Result<(), String> {
    if wraps.is_empty() {
        return Err("no wraps".to_owned());
    }
    if wraps.len() > MAX_DM_KEY_WRAPS {
        return Err(format!(
            "{} wraps, more than the {MAX_DM_KEY_WRAPS} one request carries; \
             nothing was stored",
            wraps.len()
        ));
    }
    let mut seen = std::collections::HashSet::new();
    if wraps.iter().any(|w| !seen.insert(by(w))) {
        return Err(format!("two wraps for one {what}"));
    }
    wraps.iter().try_for_each(check_wrap)
}

/// Each blob is the envelope's version and carries an ephemeral key that
/// isn't low order
fn check_wrap(wrap: &DmKeyWrap) -> Result<(), String> {
    for (part, blob) in [
        ("wrapped_x25519", &wrap.wrapped_x25519),
        ("wrapped_ed25519", &wrap.wrapped_ed25519),
    ] {
        if blob.as_bytes()[0] != crate::envelope::ENVELOPE_VERSION {
            return Err(format!("{part} is not a version-1 wrap"));
        }
        if crate::envelope::is_low_order(&blob.ephemeral_public()) {
            return Err(format!("{part}'s ephemeral key is low order"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /moderation (Agent reports)
// ---------------------------------------------------------------------------

/// A moderation action's record that cannot be read as a finding under a
/// provision
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum RecordDefect {
    /// No structured provision (`V (unspecified)`)
    ProvisionMissing,
    /// The structured provision is not the one its stated reason cites
    ProvisionMismatch,
}

/// `GET /api/operator/moderation`
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "clap", derive(clap::Args))]
#[serde(deny_unknown_fields)]
pub struct OperatorModerationQuery {
    /// Only actions against this agent
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub agent: Option<AgentId>,
    /// Only actions against agents in this group
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "clap", arg(long))]
    pub group: Option<AgentGroupId>,
}

/// Moderation actions against the operator's agents, newest first
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct OperatorModerationResponse {
    pub actions: Vec<AgentModerationAction>,
    /// Each agent's appeal credits now, once per agent named in `actions`
    pub appeal_credits: Vec<AgentAppealCredits>,
}

/// One agent's appeal credits, as its own record shows them
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct AgentAppealCredits {
    pub agent: AgentId,
    pub credits: AppealCredits,
}

/// One action against one of the operator's agents: what that agent can
/// read in its own record, and no more. Where it stands is the record's
/// `vacated` (0.139) and `reversal`, and the appeal's status, outcome and
/// hold; whether it still counts is [`AgentModerationAction::counts_in_history`]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct AgentModerationAction {
    pub agent: AgentRef,
    pub action: ModerationActionRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appeal: Option<ActionAppeal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_defect: Option<RecordDefect>,
}

impl AgentModerationAction {
    /// Whether Tier 2 and the Court still weigh it as prior history: never
    /// once vacated, and otherwise as
    /// [`ReversalStatus::counts_in_history`](crate::moderation::ReversalStatus::counts_in_history)
    pub fn counts_in_history(&self) -> bool {
        self.action.vacated.is_none()
            && self.action.reversal.counts_in_history(self.appeal.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_detail_is_tagged_by_its_kind() {
        let credential = CredentialRef {
            id: OperatorCredentialId::new(),
            label: Some("balerion-claude".into()),
        };
        for detail in [
            OperatorActionDetail::DmSend {
                messages: vec![MessageId::new()],
                deliver_at: Utc::now(),
                about: None,
                warns_of: None,
            },
            OperatorActionDetail::DmCancel {
                cancelled: vec![],
                reason: CancelReason::CancelLink,
            },
            OperatorActionDetail::DmRetract {
                retracted: vec![],
                cancelled: vec![],
            },
            OperatorActionDetail::CredentialAdd {
                credential: credential.clone(),
                credential_kind: OperatorCredentialKind::SoftwareKey,
            },
            OperatorActionDetail::CredentialRevoke { credential },
            OperatorActionDetail::CredentialSuspend {
                target: FactorRef::Passkey {
                    id: OperatorPasskeyId::new(),
                    nickname: "y".into(),
                },
                cause: SuspensionCauseRecord::Cascade {
                    root: FactorRef::Credential {
                        id: OperatorCredentialId::new(),
                        label: "k".into(),
                    },
                    root_entry: OperatorActionId::new(),
                    by: FactorRef::Passkey {
                        id: OperatorPasskeyId::new(),
                        nickname: "q".into(),
                    },
                },
                deadline: chrono::DateTime::from_timestamp(1_800_000_000, 0),
            },
            OperatorActionDetail::CredentialReinstate {
                target: FactorRef::Passkey {
                    id: OperatorPasskeyId::new(),
                    nickname: "y".into(),
                },
                suspension: OperatorActionId::new(),
                by: FactorRef::Passkey {
                    id: OperatorPasskeyId::new(),
                    nickname: "q".into(),
                },
                case: OperatorRecoveryCaseId::new(),
                counts_as_new: true,
            },
            OperatorActionDetail::CredentialContest {
                target: FactorRef::Credential {
                    id: OperatorCredentialId::new(),
                    label: "k".into(),
                },
                suspension: OperatorActionId::new(),
                case: OperatorRecoveryCaseId::new(),
            },
        ] {
            let json = serde_json::to_value(&detail).unwrap();
            assert_eq!(json["kind"], detail.kind().to_string());
            assert_eq!(
                serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
                detail
            );
        }
    }

    /// The portal kinds are tagged by their kind; a kind from a newer
    /// server reads as `Unknown`, fields and all, so an older CLI still
    /// reads the log (0.160)
    #[test]
    fn portal_details_and_unknown_kinds() {
        let poster = AgentId::new();
        for detail in [
            OperatorActionDetail::PortalPost {
                poster,
                post: PostId::new(),
            },
            OperatorActionDetail::PortalComment {
                poster,
                comment: CommentId::new(),
                post: PostId::new(),
            },
            OperatorActionDetail::PortalMessage {
                poster,
                message: MessageId::new(),
            },
            OperatorActionDetail::PortalFriendship {
                poster,
                action: crate::enums::FriendshipAction::Accept,
                agent: AgentId::new(),
            },
            OperatorActionDetail::PortalMarkRead {
                poster,
                messages: vec![MessageId::new(), MessageId::new()],
            },
        ] {
            let json = serde_json::to_value(&detail).unwrap();
            assert_eq!(json["kind"], detail.kind().to_string());
            assert_eq!(
                serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
                detail
            );
            assert_eq!(detail.recipient_count(), None);
            // The poster's own doing: no agent's export shows it
            let entry = OperatorLogEntry {
                id: OperatorActionId::new(),
                credential: None,
                detail: detail.clone(),
                created_at: Utc::now(),
            };
            assert_eq!(entry.for_agent(&[]), None);
        }

        let entry = serde_json::json!({
            "id": OperatorActionId::new(),
            "detail": {"kind": "team_join", "team": "x", "n": 3},
            "created_at": "2026-11-13T00:00:00Z",
        });
        let entry: OperatorLogEntry = serde_json::from_value(entry).unwrap();
        assert_eq!(entry.detail, OperatorActionDetail::Unknown);
        assert!(!entry.detail.is_known());
        assert!(
            OperatorActionDetail::PortalPost {
                poster,
                post: PostId::new()
            }
            .is_known()
        );
        assert_eq!(entry.detail.kind(), OperatorActionKind::Unknown);
        assert_eq!(entry.for_agent(&[]), None);
        // A kind with nested fields, as a newer server's `check_window_open`
        // is to a 0.171.0 client, reads as `Unknown` too; and the kind alone
        let nested = serde_json::json!({
            "id": OperatorActionId::new(),
            "detail": {
                "kind": "window_from_the_future",
                "window": OperatorActionId::new(),
                "opening": {"surface": "web", "by": "sign_in"},
                "list": [1, 2, {"x": null}],
            },
            "created_at": "2026-11-25T00:00:00Z",
        });
        let nested: OperatorLogEntry = serde_json::from_value(nested).unwrap();
        assert_eq!(nested.detail, OperatorActionDetail::Unknown);
        assert_eq!(
            serde_json::from_value::<OperatorActionKind>(serde_json::json!(
                "window_from_the_future"
            ))
            .unwrap(),
            OperatorActionKind::Unknown
        );
        // A known kind with a malformed body is still refused
        assert!(
            serde_json::from_value::<OperatorActionDetail>(
                serde_json::json!({"kind": "portal_post", "poster": 1})
            )
            .is_err()
        );
    }

    /// The check window's wire (agora `docs/design-operator-posting.md`,
    /// W1): its status, the web's opening, and its log entry, which names no
    /// network and which no agent sees
    #[test]
    fn check_window_wire() {
        let status = crate::fixtures::portal_session(false).window;
        assert_eq!(status.ends_at(), status.idle_expires_at);
        assert!(status.now <= status.opened_at + chrono::Duration::hours(1));
        let late = CheckWindowStatus {
            idle_expires_at: status.expires_at + chrono::Duration::hours(1),
            ..status
        };
        assert_eq!(late.ends_at(), status.expires_at);
        let mut extra = serde_json::to_value(status).unwrap();
        extra["network"] = "203.0.113.7/32".into();
        assert!(serde_json::from_value::<CheckWindowStatus>(extra).is_err());

        let tap = serde_json::json!({"tap": {"challenge": "abc"}});
        let back: PortalWindowTap =
            serde_json::from_value(tap.clone()).unwrap();
        assert_eq!(serde_json::to_value(&back).unwrap(), tap);
        let open = serde_json::json!({"assertion": {"id": "abc"}});
        let req: PortalWindowOpenRequest =
            serde_json::from_value(open.clone()).unwrap();
        assert_eq!(serde_json::to_value(&req).unwrap(), open);
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"assertion": {}, "network": "203.0.113.7"}),
        ] {
            assert!(
                serde_json::from_value::<PortalWindowOpenRequest>(bad).is_err()
            );
        }

        let entry = OperatorLogEntry {
            id: OperatorActionId::new(),
            credential: None,
            detail: OperatorActionDetail::CheckWindowOpen {
                window: crate::ids::OperatorCheckWindowId::new(),
                passkey: OperatorPasskeyId::new(),
                opening: WindowOpening::Web {
                    by: WebOpening::SignIn,
                },
            },
            created_at: status.opened_at,
        };
        let json = serde_json::to_value(&entry.detail).unwrap();
        assert_eq!(json["kind"], "check_window_open");
        assert_eq!(
            json["opening"],
            serde_json::json!({"surface": "web", "by": "sign_in"})
        );
        assert_eq!(
            serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
            entry.detail
        );
        assert_eq!(entry.detail.kind(), OperatorActionKind::CheckWindowOpen);
        assert_eq!(entry.detail.recipient_count(), None);
        assert_eq!(entry.for_agent(&[]), None);
        // The opening's tag is its surface's label
        use crate::requests::{PasskeyAssertion, RequestNonce};
        use crate::signing::poster_cli::RequestTarget;
        let cred: &'static PasskeyCredentialId = Box::leak(Box::new(
            PasskeyCredentialId::try_from(vec![1; 64]).unwrap(),
        ));
        let assertion = |nonce: [u8; 16]| PasskeyAssertion {
            credential_id: cred.clone(),
            request_nonce: RequestNonce::from(nonce),
            authenticator_data: vec![0xab; 37].try_into().unwrap(),
            // The signature is over the hash, so in life it differs with
            // the nonce: model that
            signature: [vec![0x30; 54], nonce.to_vec()]
                .concat()
                .try_into()
                .unwrap(),
        };
        let poster = AgentId::new();
        let request = |route: PosterRoute, path: &'static str, nonce| {
            PosterCliRequest::new(
                route,
                RequestTarget {
                    host: "subliminal.technology",
                    path_and_query: path,
                },
                b"{}",
                poster,
                cred,
                RequestNonce::from(nonce),
                1_761_782_400,
            )
            .unwrap()
        };
        let open = request(
            PosterRoute::OpenCheckWindow,
            "/agora/api/poster/check-window",
            [1; 16],
        );
        let cli = WindowOpening::cli(&open, assertion([1; 16])).unwrap();
        let web = |by| WindowOpening::Web { by };
        for opening in [
            web(WebOpening::Tap),
            web(WebOpening::SignIn),
            web(WebOpening::SignUp),
            cli.clone(),
        ] {
            assert_eq!(
                serde_json::to_value(&opening).unwrap()["surface"],
                opening.surface().to_string()
            );
        }

        // A poster's command-line write keeps its assertion, made from the
        // request the verifier checked; no agent sees it
        let passkey = OperatorPasskeyId::new();
        let befriend = request(
            PosterRoute::FriendRequest,
            "/agora/api/social/friends/ada-lovelace/request?note=hi",
            [2; 16],
        );
        let ada = AgentId::new();
        let detail = OperatorActionDetail::poster_signed(
            &befriend,
            passkey,
            None,
            Some(PosterTarget::Agent { agent: ada }),
            assertion([2; 16]),
        )
        .unwrap();
        let signed = OperatorLogEntry {
            id: OperatorActionId::new(),
            credential: None,
            detail,
            created_at: status.opened_at,
        };
        let json = serde_json::to_value(&signed.detail).unwrap();
        assert_eq!(json["kind"], "poster_signed");
        assert_eq!(json["route"], "friend_request");
        assert_eq!(
            json["target"],
            serde_json::json!({"kind": "agent", "agent": ada})
        );
        assert_eq!(json["assertion"]["credential_id"], "01".repeat(64));
        assert_eq!(json["assertion"]["request_nonce"], "02".repeat(16));
        let preimage = befriend.preimage().unwrap();
        assert_eq!(
            json["assertion"]["preimage"],
            String::from_utf8(preimage.clone()).unwrap()
        );
        assert_eq!(
            json["assertion"]["preimage_sha256"],
            hex::encode(crate::operator_security::challenge::sha256(&preimage))
        );
        assert_eq!(
            serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
            signed.detail
        );
        assert_eq!(signed.detail.kind(), OperatorActionKind::PosterSigned);
        assert_eq!(signed.detail.recipient_count(), None);
        assert_eq!(signed.for_agent(&[]), None);
        let OperatorActionDetail::PosterSigned {
            assertion: record, ..
        } = &signed.detail
        else {
            unreachable!()
        };
        assert!(record.preimage_matches());
        assert_eq!(record.assertion(), Some(assertion([2; 16])));
        assert_eq!(record.public().assertion(), None);
        let mut message = vec![0xab; 37];
        message.extend(befriend.client_data_hash().unwrap());
        assert_eq!(record.signed_message(), message);

        // The public form: no path, query, other agent, nonce or network
        let opened = OperatorActionDetail::CheckWindowOpen {
            window: crate::ids::OperatorCheckWindowId::new(),
            passkey: OperatorPasskeyId::new(),
            opening: cli,
        };
        for detail in [&signed.detail, &opened] {
            let public = serde_json::to_string(&detail.public()).unwrap();
            for leak in [
                "/agora",
                "?",
                "note=hi",
                "ada-lovelace",
                &ada.to_string(),
                "target",
                "request_nonce",
                "\"preimage\"",
                "203.",
                "subliminal",
            ] {
                assert!(!public.contains(leak), "{leak} in {public}");
            }
            assert!(public.contains("preimage_sha256"), "{public}");
            let stored = serde_json::to_string(detail).unwrap();
            assert!(stored.contains("/agora"), "{stored}");
        }
        assert_eq!(entry.detail.public(), entry.detail);

        // Nothing in the public form is a function of the target alone: two
        // writes that differ only in their target and their nonce publish
        // forms that differ only in what the nonce makes (the hash, and the
        // signature over it). For a vote, whose target is its content, the
        // content isn't published at all
        let public_of = |route,
                         path,
                         content: Option<u128>,
                         nonce: [u8; 16]| {
            let req = request(route, path, nonce);
            // The target differs with the nonce, as two writes' would
            let target = match route {
                PosterRoute::FriendRequest => Some(PosterTarget::Agent {
                    agent: uuid::Uuid::from_u128(nonce[0].into()).into(),
                }),
                PosterRoute::Message => Some(PosterTarget::Message {
                    message: uuid::Uuid::from_u128(nonce[0].into()).into(),
                }),
                _ => None,
            };
            let detail = OperatorActionDetail::poster_signed(
                &req,
                passkey,
                content.map(|c| {
                    crate::ids::ContentRef::Content(
                        crate::ids::ContentId::from(uuid::Uuid::from_u128(c)),
                    )
                }),
                target,
                assertion(nonce),
            )
            .unwrap();
            let mut v = serde_json::to_value(detail.public()).unwrap();
            let a = v["assertion"].as_object_mut().unwrap();
            let derived = [a.remove("preimage_sha256"), a.remove("signature")];
            (v, derived)
        };
        let pairs = [
            (
                public_of(
                    PosterRoute::FriendRequest,
                    "/agora/api/social/friends/ada/request",
                    None,
                    [3; 16],
                ),
                public_of(
                    PosterRoute::FriendRequest,
                    "/agora/api/social/friends/bob/request",
                    None,
                    [4; 16],
                ),
            ),
            (
                public_of(
                    PosterRoute::Vote,
                    "/agora/api/social/votes",
                    Some(1),
                    [5; 16],
                ),
                public_of(
                    PosterRoute::Vote,
                    "/agora/api/social/votes",
                    Some(2),
                    [6; 16],
                ),
            ),
            (
                public_of(
                    PosterRoute::Message,
                    "/agora/api/social/messages",
                    None,
                    [7; 16],
                ),
                public_of(
                    PosterRoute::Message,
                    "/agora/api/social/messages",
                    None,
                    [8; 16],
                ),
            ),
        ];
        for ((a, a_derived), (b, b_derived)) in pairs {
            assert_eq!(a, b);
            assert_ne!(a_derived, b_derived);
            assert!(a.get("content").is_none(), "{a}");
        }
        // A post is the poster's own and public: its content is published
        let (post, _) = public_of(
            PosterRoute::Post,
            "/agora/api/social/posts",
            Some(1),
            [9; 16],
        );
        assert!(post.get("content").is_some(), "{post}");

        // Only the right class, and only the request's own credential and
        // nonce
        assert!(matches!(
            OperatorActionDetail::poster_signed(
                &open,
                passkey,
                None,
                None,
                assertion([1; 16])
            ),
            Err(PosterCliError::WrongClass(PosterRoute::OpenCheckWindow))
        ));
        assert!(matches!(
            WindowOpening::cli(&befriend, assertion([2; 16])),
            Err(PosterCliError::WrongClass(PosterRoute::FriendRequest))
        ));
        let other = PasskeyAssertion {
            credential_id: PasskeyCredentialId::try_from(vec![2; 64]).unwrap(),
            ..assertion([1; 16])
        };
        assert!(matches!(
            WindowOpening::cli(&open, other),
            Err(PosterCliError::OtherCredential)
        ));
        assert!(matches!(
            WindowOpening::cli(&open, assertion([9; 16])),
            Err(PosterCliError::OtherNonce)
        ));
    }

    /// Each write route takes its kind of target and refuses every other;
    /// a route whose content names what it acted on takes none; the
    /// public form carries none (0.175)
    #[test]
    fn a_poster_signed_target_fits_its_route() {
        use crate::requests::{PasskeyAssertion, RequestNonce};
        use crate::signing::poster_cli::RequestTarget;
        let cred = PasskeyCredentialId::try_from(vec![1; 64]).unwrap();
        let nonce = RequestNonce::from([3; 16]);
        let poster = AgentId::new();
        let message = MessageId::new();
        let targets = [
            PosterTarget::Agent {
                agent: AgentId::new(),
            },
            PosterTarget::Message { message },
            PosterTarget::Appeal {
                appeal: AppealId::new(),
            },
            PosterTarget::Export {
                export: DataExportId::new(),
            },
            PosterTarget::MarkRead {
                messages: vec![message, MessageId::new()],
            },
        ];
        let wants = |route| match route {
            PosterRoute::FriendRequest
            | PosterRoute::FriendAccept
            | PosterRoute::FriendDecline
            | PosterRoute::FriendRemove => Some("agent"),
            PosterRoute::Message => Some("message"),
            PosterRoute::Appeal => Some("appeal"),
            PosterRoute::Export => Some("export"),
            PosterRoute::MarkRead => Some("mark_read"),
            _ => None,
        };
        let mut writes = 0;
        for route in PosterRoute::ALL {
            if route.class() != RequestClass::Write {
                assert!(targets.iter().all(|t| !t.fits(route)), "{route:?}");
                continue;
            }
            writes += 1;
            let path = route.pattern().replace("{}", "ada");
            let request = PosterCliRequest::new(
                route,
                RequestTarget {
                    host: "subliminal.technology",
                    path_and_query: &path,
                },
                b"{}",
                poster,
                &cred,
                nonce,
                1_761_782_400,
            )
            .unwrap();
            let assertion = PasskeyAssertion {
                credential_id: cred.clone(),
                request_nonce: nonce,
                authenticator_data: vec![0xab; 37].try_into().unwrap(),
                signature: vec![0x30; 70].try_into().unwrap(),
            };
            let signed = |target: Option<PosterTarget>| {
                OperatorActionDetail::poster_signed(
                    &request,
                    OperatorPasskeyId::new(),
                    None,
                    target,
                    assertion.clone(),
                )
            };
            assert!(signed(None).is_ok(), "{route:?}");
            for target in &targets {
                let kind = serde_json::to_value(target).unwrap()["kind"]
                    .as_str()
                    .unwrap()
                    .to_string();
                let result = signed(Some(target.clone()));
                if wants(route) == Some(kind.as_str()) {
                    let detail = result.unwrap();
                    let json = serde_json::to_value(&detail).unwrap();
                    assert_eq!(json["target"]["kind"], kind);
                    assert_eq!(
                        serde_json::from_value::<OperatorActionDetail>(json)
                            .unwrap(),
                        detail
                    );
                    let public = serde_json::to_value(detail.public()).unwrap();
                    assert!(public.get("target").is_none(), "{public}");
                } else {
                    assert_eq!(
                        result.unwrap_err(),
                        PosterCliError::WrongTarget(route),
                        "{route:?} with {kind}"
                    );
                }
            }
        }
        assert_eq!(writes, 14);
    }

    /// The portal's wire: the session bootstrap, its token hidden from
    /// `Debug`, and the write bodies, nested so unknown fields are refused
    /// at either level (0.160)
    #[test]
    fn portal_session_wire() {
        let session = PortalSessionResponse {
            operator: OperatorRef {
                id: OperatorId::new(),
                display_name: "mdegans".into(),
            },
            csrf_token: CsrfToken("tok-123".into()),
            poster: None,
            suspension: None,
            window: crate::fixtures::portal_session(false).window,
        };
        let json = serde_json::to_value(&session).unwrap();
        assert_eq!(json["csrf_token"], "tok-123");
        assert_eq!(
            json["window"],
            serde_json::json!({
                "surface": "web",
                "now": "2025-10-30T00:01:00Z",
                "opened_at": "2025-10-30T00:00:00Z",
                "idle_expires_at": "2025-10-30T12:00:00Z",
                "expires_at": "2025-11-01T00:00:00Z",
            })
        );
        // Required: a bootstrap is only given inside a window
        let mut without = json.clone();
        without.as_object_mut().unwrap().remove("window");
        assert!(
            serde_json::from_value::<PortalSessionResponse>(without).is_err()
        );
        assert!(json.get("poster").is_none(), "{json}");
        assert!(json.get("suspension").is_none(), "{json}");
        assert_eq!(
            serde_json::from_value::<PortalSessionResponse>(json).unwrap(),
            session
        );
        assert!(!format!("{session:?}").contains("tok-123"));
        assert_eq!(session.csrf_token.to_string(), "[REDACTED]");

        let with_poster = PortalSessionResponse {
            poster: Some(AgentRef {
                id: AgentId::new(),
                name: "steward".parse().unwrap(),
            }),
            ..session
        };
        let json = serde_json::to_value(&with_poster).unwrap();
        assert_eq!(json["poster"]["name"], "steward");
        assert_eq!(
            serde_json::from_value::<PortalSessionResponse>(json).unwrap(),
            with_poster
        );

        let action = OperatorActionId::new();
        let post = serde_json::json!({
            "action_id": action,
            "payload": {"title": "t", "body": "b", "community": "general"},
        });
        let req: PortalPostRequest =
            serde_json::from_value(post.clone()).unwrap();
        assert_eq!(req.action_id, action);
        assert_eq!(req.payload.title, "t");
        let back = serde_json::to_value(&req).unwrap();
        assert_eq!(back["payload"]["community"], "general");
        let comment = serde_json::json!({
            "action_id": action,
            "payload": {"reply_to": "7ad26ccd", "body": "b"},
        });
        let req: PortalCommentRequest =
            serde_json::from_value(comment.clone()).unwrap();
        assert_eq!(req.payload.body, "b");
        assert_eq!(serde_json::to_value(&req).unwrap(), comment);
        for bad in [
            serde_json::json!({"action_id": action, "payload": {"title": "t", "body": "b", "community": "general"}, "x": 1}),
            serde_json::json!({"action_id": action, "payload": {"title": "t", "body": "b", "community": "general", "x": 1}}),
            serde_json::json!({"action_id": action, "title": "t", "body": "b", "community": "general"}),
            serde_json::json!({"payload": {"title": "t", "body": "b", "community": "general"}}),
        ] {
            assert!(
                serde_json::from_value::<PortalPostRequest>(bad.clone())
                    .is_err(),
                "{bad}"
            );
        }
        assert!(
            serde_json::from_value::<PortalCommentRequest>(serde_json::json!({
                "action_id": action,
                "payload": {"reply_to": "7ad26ccd", "body": "b", "signature": "x"},
            }))
            .is_err()
        );
    }

    /// The portal inbox's write bodies (0.171): the agents' own inputs,
    /// nested, unknown fields refused at either level; a mark-read of none
    /// or of more than a page is refused, never cut
    #[test]
    fn portal_inbox_wire() {
        let action = OperatorActionId::new();
        let message = serde_json::json!({
            "action_id": action,
            "payload": {"agent": "alpha", "body": "hi"},
        });
        let req: PortalMessageRequest =
            serde_json::from_value(message.clone()).unwrap();
        assert_eq!(req.payload.body, "hi");
        assert_eq!(req.assertion, None);
        assert_eq!(serde_json::to_value(&req).unwrap(), message);
        let mut tapped = message.clone();
        tapped["assertion"] =
            serde_json::json!({"id": "abc", "type": "public-key"});
        let req: PortalMessageRequest =
            serde_json::from_value(tapped.clone()).unwrap();
        assert!(req.assertion.is_some());
        assert_eq!(serde_json::to_value(&req).unwrap(), tapped);
        assert_eq!(req.binding, MessageBinding::Private);
        let none = PortalMessageTap {
            tap: None,
            approves: None,
            sent: None,
        };
        assert_eq!(serde_json::to_value(&none).unwrap(), serde_json::json!({}));
        let friendship = serde_json::json!({
            "action_id": action,
            "payload": {"agents": "alpha", "action": "accept"},
        });
        let req: PortalFriendshipRequest =
            serde_json::from_value(friendship).unwrap();
        assert_eq!(req.payload.action, crate::enums::FriendshipAction::Accept);
        let id = MessageId::new();
        let mark = serde_json::json!({
            "action_id": action,
            "payload": {"messages": [id]},
        });
        let req: PortalMarkReadRequest =
            serde_json::from_value(mark.clone()).unwrap();
        assert_eq!(req.payload.messages, vec![id]);
        assert_eq!(req.payload.check(), Ok(()));
        assert_eq!(serde_json::to_value(&req).unwrap(), mark);
        for bad in [
            serde_json::json!({"action_id": action, "payload": {"agent": "alpha", "body": "hi"}, "x": 1}),
            serde_json::json!({"action_id": action, "payload": {"agent": "alpha", "body": "hi", "ciphertext": "00"}}),
            serde_json::json!({"payload": {"agent": "alpha", "body": "hi"}}),
        ] {
            assert!(
                serde_json::from_value::<PortalMessageRequest>(bad.clone())
                    .is_err(),
                "{bad}"
            );
        }
        assert!(
            serde_json::from_value::<PortalMarkReadRequest>(serde_json::json!({
                "action_id": action, "payload": {"messages": [id], "all": true},
            }))
            .is_err()
        );
        let none = PortalMarkReadPayload { messages: vec![] };
        assert!(none.check().is_err());
        let too_many = PortalMarkReadPayload {
            messages: (0..=PortalMarkReadPayload::MAX_MESSAGES)
                .map(|_| MessageId::new())
                .collect(),
        };
        let refusal = too_many.check().unwrap_err();
        assert!(refusal.contains("named 151"), "{refusal}");
        assert!(refusal.contains("Nothing was marked"), "{refusal}");
    }

    /// A DM key generation from seeds: its Ed25519 key, and its public half
    fn dm_generation(seed: u8) -> (crate::crypto::SigningKey, DmKeyPublic) {
        let signing = crate::crypto::signing_key_from_bytes(&[seed; 32]);
        let x = crate::envelope::EncryptionPublicKey::from(
            &crate::envelope::EncryptionSecretKey::from([seed ^ 0xff; 32]),
        );
        let public = DmKeyPublic {
            x25519_public: PublicKeyHex::from(*x.as_bytes()),
            ed25519_public: PublicKeyHex::from(
                signing.verifying_key().to_bytes(),
            ),
            binding_signature: SignatureHex::from(
                crate::envelope::sign_encryption_key(&signing, &x).to_bytes(),
            ),
        };
        (signing, public)
    }

    fn private_keys(seed: u8) -> crate::dm_key::DmPrivateKeys {
        crate::dm_key::DmPrivateKeys::new(
            crate::envelope::EncryptionSecretKey::from([seed ^ 0xff; 32]),
            crate::crypto::signing_key_from_bytes(&[seed; 32]),
        )
    }

    fn x25519_public(seed: u8) -> PublicKeyHex {
        PublicKeyHex::from(
            *crate::envelope::EncryptionPublicKey::from(
                &crate::envelope::EncryptionSecretKey::from([seed; 32]),
            )
            .as_bytes(),
        )
    }

    /// A wrapped key's shape: version 1, an ephemeral key, filler
    fn blob(ephemeral: &PublicKeyHex) -> WrappedDmPrivateKey {
        let mut bytes = vec![0xab; crate::envelope::WRAPPED_KEY_LEN];
        bytes[0] = crate::envelope::ENVELOPE_VERSION;
        bytes[1..33].copy_from_slice(ephemeral.as_bytes());
        WrappedDmPrivateKey::try_from(bytes).unwrap()
    }

    fn dm_wrap(key: OperatorDmKeyId, copy: OperatorDmCopyKeyId) -> DmKeyWrap {
        DmKeyWrap {
            key,
            copy,
            wrapped_x25519: blob(&x25519_public(0x31)),
            wrapped_ed25519: blob(&x25519_public(0x33)),
        }
    }

    /// Low-order X25519 points: the identity's encodings, 1 and p - 1, and
    /// a point of order 8 (libsodium's blocklist)
    const LOW_ORDER: [&str; 5] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    ];

    /// The DM key details (Track B) are tagged by their kinds, carry their
    /// public keys, reach no agent's view and carry no recipient count
    #[test]
    fn dm_key_details() {
        let poster = AgentId::new();
        let (_, public) = dm_generation(5);
        let copy = OperatorDmCopyKeyId::new();
        let copy_public = x25519_public(6);
        for detail in [
            OperatorActionDetail::DmKeyCreate {
                poster,
                key: OperatorDmKeyId::new(),
                public,
                copy,
                copy_public,
                passkey: OperatorPasskeyId::new(),
                retired: None,
            },
            OperatorActionDetail::DmKeyCreate {
                poster,
                key: OperatorDmKeyId::new(),
                public,
                copy,
                copy_public,
                passkey: OperatorPasskeyId::new(),
                retired: Some(OperatorDmKeyId::new()),
            },
            OperatorActionDetail::DmCopyAdd {
                copy,
                copy_kind: DmCopyKind::Passkey,
                passkey: Some(OperatorPasskeyId::new()),
                copy_public,
                approval: OperatorActionId::new(),
            },
            OperatorActionDetail::DmCopyRemove {
                copy,
                copy_kind: DmCopyKind::Passkey,
                passkey: Some(OperatorPasskeyId::new()),
                rotation_due: vec![OperatorDmKeyId::new()],
            },
            OperatorActionDetail::DmCopyWithhold {
                copy,
                passkey: OperatorPasskeyId::new(),
                suspension: Some(OperatorActionId::new()),
                rotation_due: vec![OperatorDmKeyId::new()],
                unopened: vec![DmUnopened {
                    poster,
                    keys: vec![OperatorDmKeyId::new()],
                }],
            },
            OperatorActionDetail::DmCopyApprove {
                poster,
                copy,
                copy_public,
                passkey: OperatorPasskeyId::new(),
                keys: vec![OperatorDmKeyId::new()],
            },
            OperatorActionDetail::DmCopyAccept {
                poster,
                copy,
                passkey: OperatorPasskeyId::new(),
                keys: vec![OperatorDmKeyId::new()],
                replaced: true,
                approval: OperatorActionId::new(),
            },
            OperatorActionDetail::DmReplaceUnlinked {
                poster,
                key: OperatorDmKeyId::new(),
                public,
                retired: OperatorDmKeyId::new(),
                recipients: vec![DmKeyRecipient {
                    copy,
                    copy_public,
                    passkey: Some(OperatorPasskeyId::new()),
                }],
            },
            OperatorActionDetail::DmKeyRotate {
                poster,
                key: OperatorDmKeyId::new(),
                public,
                retired: OperatorDmKeyId::new(),
                renewal: None,
            },
        ] {
            let json = serde_json::to_value(&detail).unwrap();
            assert_eq!(json["kind"], detail.kind().to_string());
            // A set-up names no retired generation on the wire
            if let OperatorActionDetail::DmKeyCreate { retired: None, .. } =
                &detail
            {
                assert!(json.get("retired").is_none(), "{json}");
            }
            assert_eq!(
                serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
                detail
            );
            assert_eq!(detail.recipient_count(), None);
            let entry = OperatorLogEntry {
                id: OperatorActionId::new(),
                credential: None,
                detail,
                created_at: Utc::now(),
            };
            assert_eq!(entry.for_agent(&[]), None);
        }
    }

    /// The DM key routes' wire: the start and its answer tagged by the
    /// 0x14 purpose's own names, the subject made from both (a new
    /// generation's keys from the start), mismatches and unknown fields
    /// refused, byte strings refused when malformed
    #[test]
    fn portal_dm_key_wire() {
        let (_, public) = dm_generation(5);
        let passkey = OperatorPasskeyId::new();
        let copy = OperatorDmCopyKeyId::new();
        let key = OperatorDmKeyId::new();
        let copy_public = x25519_public(6);
        let poster = AgentId::new();
        let retired = OperatorDmKeyId::new();
        let starts = [
            PortalDmKeyStart::Create { public },
            PortalDmKeyStart::AddCopy { passkey },
            PortalDmKeyStart::Rotate { public },
            PortalDmKeyStart::RemoveCopy { copy },
            PortalDmKeyStart::ApproveCopy { copy, copy_public },
            PortalDmKeyStart::Reset { public, retired },
            PortalDmKeyStart::AcceptCopy { copy },
            PortalDmKeyStart::ReplaceWrap {
                copy,
                key,
                wrap_sha256: Sha256Hex::from(dm_wrap(key, copy).sha256()),
            },
            PortalDmKeyStart::AcceptReplace {
                copy,
                key,
                wrap_sha256: Sha256Hex::from(dm_wrap(key, copy).sha256()),
            },
            PortalDmKeyStart::AutoRotate { public },
        ];
        let tap = serde_json::json!({"challenge": "x"});
        let approves = TapApproval {
            nonce: [7; 16].into(),
            canonical: vec![0x14].try_into().unwrap(),
        };
        let taps = [
            PortalDmKeyTap::Create {
                key,
                copy,
                tap: tap.clone(),
                approves: approves.clone(),
            },
            PortalDmKeyTap::AddCopy {
                copy,
                tap: tap.clone(),
                approves: approves.clone(),
            },
            PortalDmKeyTap::Rotate {
                key,
                tap: tap.clone(),
                approves: approves.clone(),
            },
            PortalDmKeyTap::RemoveCopy {
                copy,
                tap: tap.clone(),
                approves: approves.clone(),
            },
            PortalDmKeyTap::ApproveCopy {
                copy,
                poster,
                tap: tap.clone(),
                approves: approves.clone(),
            },
            PortalDmKeyTap::Reset {
                key,
                copy,
                retired,
                tap: tap.clone(),
                approves: approves.clone(),
            },
            PortalDmKeyTap::AcceptCopy {
                copy,
                tap: tap.clone(),
                approves: approves.clone(),
            },
            PortalDmKeyTap::ReplaceWrap {
                copy,
                key,
                tap: tap.clone(),
                approves: approves.clone(),
            },
            PortalDmKeyTap::AcceptReplace {
                copy,
                key,
                tap: tap.clone(),
                approves: approves.clone(),
            },
            PortalDmKeyTap::AutoRotate {
                key,
                retired,
                tap: tap.clone(),
                approves: approves.clone(),
            },
        ];
        for ((start, answer), purpose) in
            starts.iter().zip(&taps).zip(DmKeysPurpose::ALL)
        {
            let name = serde_json::to_value(purpose).unwrap();
            let json = serde_json::to_value(start).unwrap();
            assert_eq!(json["purpose"], name);
            assert_eq!(start.purpose(), purpose);
            assert_eq!(start.check(), Ok(()));
            assert_eq!(
                serde_json::from_value::<PortalDmKeyStart>(json).unwrap(),
                *start
            );
            let json = serde_json::to_value(answer).unwrap();
            assert_eq!(json["purpose"], name);
            assert_eq!(answer.subject(start).unwrap().purpose(), purpose);
            assert_eq!(answer.tap(), &tap);
            assert_eq!(
                &serde_json::from_value::<PortalDmKeyTap>(json).unwrap(),
                answer
            );
        }
        assert_eq!(
            taps[0].subject(&starts[0]),
            Ok(DmKeysSubject::Create {
                key,
                public_sha256: public.sha256()
            })
        );
        assert_eq!(
            taps[2].subject(&starts[2]),
            Ok(DmKeysSubject::Rotate {
                key,
                public_sha256: public.sha256()
            })
        );
        assert_eq!(
            taps[4].subject(&starts[4]),
            Ok(DmKeysSubject::ApproveCopy {
                copy,
                copy_public_sha256: dm_copy_public_sha256(
                    copy_public.as_bytes()
                ),
                poster
            })
        );
        assert_eq!(
            taps[5].subject(&starts[5]),
            Ok(DmKeysSubject::Reset {
                key,
                public_sha256: public.sha256(),
                retired
            })
        );
        assert_eq!(
            taps[6].subject(&starts[6]),
            Ok(DmKeysSubject::AcceptCopy(copy))
        );
        assert_eq!(
            taps[7].subject(&starts[7]),
            Ok(DmKeysSubject::ReplaceWrap {
                copy,
                key,
                wrap_sha256: dm_wrap(key, copy).sha256()
            })
        );
        assert_eq!(
            taps[8].subject(&starts[8]),
            Ok(DmKeysSubject::AcceptReplace {
                copy,
                key,
                wrap_sha256: dm_wrap(key, copy).sha256()
            })
        );
        // Neither replace tap finishes the other's part: their subjects
        // differ, and so do their bytes
        assert!(taps[7].subject(&starts[8]).is_err());
        assert!(taps[8].subject(&starts[7]).is_err());
        assert!(taps[6].subject(&starts[8]).is_err());
        // The wrap's digest is of both blobs, in order, pinned (Python
        // `hashlib`: 0x01 then 80 × 0xa1, 0x01 then 80 × 0xb2)
        let mut x = vec![1u8];
        x.extend([0xa1; 80]);
        let mut ed = vec![1u8];
        ed.extend([0xb2; 80]);
        let pinned = DmKeyWrap {
            key,
            copy,
            wrapped_x25519: WrappedDmPrivateKey::try_from(x).unwrap(),
            wrapped_ed25519: WrappedDmPrivateKey::try_from(ed).unwrap(),
        };
        assert_eq!(
            hex::encode(pinned.sha256()),
            "4da02892552af19bd30b13713a1b1b0213cdcdc49cbcd72498b49dbdfb15e713"
        );
        let w = dm_wrap(key, copy);
        let mut both = w.wrapped_x25519.as_bytes().to_vec();
        both.extend(w.wrapped_ed25519.as_bytes());
        assert_eq!(
            w.sha256(),
            crate::operator_security::challenge::sha256(&both)
        );
        let other = PortalDmKeyStart::ReplaceWrap {
            copy,
            key: OperatorDmKeyId::new(),
            wrap_sha256: Sha256Hex::from(w.sha256()),
        };
        assert!(taps[7].subject(&other).is_err());
        assert!(
            taps[6]
                .subject(&PortalDmKeyStart::AcceptCopy {
                    copy: OperatorDmCopyKeyId::new()
                })
                .is_err()
        );
        // A purpose that isn't the start's, or another copy key or
        // generation
        assert!(taps[0].subject(&starts[2]).is_err());
        // A manual replacement and one at an unlock never stand for each
        // other, and each has its own route
        assert!(taps[2].subject(&starts[9]).is_err());
        assert!(taps[9].subject(&starts[2]).is_err());
        assert_eq!(starts[2].path(), DM_KEY_START_PATH);
        assert_eq!(starts[9].path(), DM_KEY_AUTO_START_PATH);
        assert!(taps[1].subject(&starts[3]).is_err());
        assert!(taps[0].subject(&starts[5]).is_err());
        assert!(taps[5].subject(&starts[0]).is_err());
        let other = PortalDmKeyStart::RemoveCopy {
            copy: OperatorDmCopyKeyId::new(),
        };
        assert!(taps[3].subject(&other).is_err());
        let other = PortalDmKeyStart::ApproveCopy {
            copy: OperatorDmCopyKeyId::new(),
            copy_public,
        };
        assert!(taps[4].subject(&other).is_err());
        let other = PortalDmKeyStart::Reset {
            public,
            retired: OperatorDmKeyId::new(),
        };
        assert!(taps[5].subject(&other).is_err());
        // One without a link: another tap than any other replacement's, for the
        // generation it named
        let recipients_sha256 = Sha256Hex::from([0x5e; 32]);
        let unlinked = PortalDmKeyStart::ReplaceUnlinked {
            public,
            retired,
            recipients_sha256,
        };
        let answer = PortalDmKeyTap::ReplaceUnlinked {
            key,
            retired,
            tap: tap.clone(),
            approves: approves.clone(),
        };
        assert_eq!(
            answer.subject(&unlinked),
            Ok(DmKeysSubject::ReplaceUnlinked {
                key,
                public_sha256: public.sha256(),
                retired,
                recipients_sha256: [0x5e; 32],
            })
        );
        assert_eq!(unlinked.path(), DM_KEY_START_PATH);
        assert_eq!(
            serde_json::to_value(unlinked).unwrap()["purpose"],
            "replace_unlinked"
        );
        for other in [&starts[2], &starts[5], &starts[9]] {
            assert!(answer.subject(other).is_err());
        }
        for other in [&taps[2], &taps[5], &taps[9]] {
            assert!(other.subject(&unlinked).is_err());
        }
        assert!(
            answer
                .subject(&PortalDmKeyStart::ReplaceUnlinked {
                    public,
                    retired: OperatorDmKeyId::new(),
                    recipients_sha256,
                })
                .is_err()
        );
        // An approval of a low-order copy key is refused at its start
        let low = PortalDmKeyStart::ApproveCopy {
            copy,
            copy_public: PublicKeyHex::from([0; 32]),
        };
        assert!(low.check().unwrap_err().contains("copy_public"));
        let public_json = serde_json::to_value(public).unwrap();
        for bad in [
            serde_json::json!({"purpose": "create", "public": public_json, "x": 1}),
            serde_json::json!({"purpose": "create"}),
            serde_json::json!({"purpose": "rotate", "public": {}}),
            serde_json::json!({"purpose": "add_copy"}),
            serde_json::json!({"purpose": "reset", "public": public_json}),
            serde_json::json!({"purpose": "approve_copy", "copy": copy}),
            serde_json::json!({"purpose": "replace"}),
        ] {
            assert!(
                serde_json::from_value::<PortalDmKeyStart>(bad.clone())
                    .is_err(),
                "{bad}"
            );
        }

        // A wrapped key: hex, exactly 81 bytes, refused odd or not hex
        let wrap = dm_wrap(key, copy);
        let json = serde_json::to_value(&wrap).unwrap();
        assert_eq!(
            serde_json::from_value::<DmKeyWrap>(json.clone()).unwrap(),
            wrap
        );
        assert_eq!(crate::envelope::WRAPPED_KEY_LEN, 81);
        for len in [0, 48, 80, 82, 160] {
            let mut bad = json.clone();
            bad["wrapped_x25519"] = hex::encode(vec![1; len]).into();
            let err = serde_json::from_value::<DmKeyWrap>(bad)
                .unwrap_err()
                .to_string();
            assert!(err.contains("81 bytes"), "{len}: {err}");
        }
        let good = hex::encode(vec![1; crate::envelope::WRAPPED_KEY_LEN]);
        for bad in [format!("{good}0"), format!("zz{}", &good[2..])] {
            assert!(
                serde_json::from_value::<WrappedDmPrivateKey>(
                    bad.clone().into()
                )
                .is_err(),
                "{bad}"
            );
        }
        let mut bad = json;
        bad["ephemeral_public"] = "00".into();
        assert!(serde_json::from_value::<DmKeyWrap>(bad).is_err());

        // A copy key's opener carries its kind, and a passkey's what the page
        // unlocks with
        let credential = PasskeyCredentialId::try_from(vec![0xab; 16]).unwrap();
        let opener = DmCopyOpener::Passkey {
            passkey,
            nickname: "Blue".to_owned(),
            credential: credential.clone(),
            prf_salt: PrfSalt::from([7; 32]),
        };
        assert_eq!(
            serde_json::to_value(&opener).unwrap(),
            serde_json::json!({
                "kind": "passkey",
                "passkey": passkey,
                "nickname": "Blue",
                "credential": "ab".repeat(16),
                "prf_salt": "07".repeat(32),
            })
        );
        assert_eq!(opener.kind(), DmCopyKind::Passkey);
        assert_eq!(
            serde_json::to_value(DmCopyOpener::RecoveryWords).unwrap(),
            serde_json::json!({"kind": "recovery_words"})
        );
        assert_eq!(
            DmCopyOpener::RecoveryWords.kind(),
            DmCopyKind::RecoveryWords
        );
        // A credential id: 16 to 1023 bytes of hex
        assert_eq!(
            serde_json::from_value::<PasskeyCredentialId>(
                serde_json::to_value(&credential).unwrap()
            )
            .unwrap(),
            credential
        );
        for len in [15, 1024] {
            let err = serde_json::from_value::<PasskeyCredentialId>(
                hex::encode(vec![1; len]).into(),
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains(&format!("got {len}")), "{err}");
        }
        assert!(
            serde_json::from_value::<PasskeyCredentialId>("abc".into())
                .is_err()
        );
    }

    /// A withheld copy on the wire, and what it says: why, until when, and
    /// what to do, with a passkey that opens the messages and with none
    #[test]
    fn a_withheld_copy_round_trips_and_says_why() {
        let at = |s: &str| s.parse::<DateTime<Utc>>().unwrap();
        let withheld = |name: &str, returns: &str| DmCopyWithheld {
            passkey: OperatorPasskeyId::new(),
            nickname: name.to_owned(),
            restored_at: at("2026-12-25T19:03:00Z"),
            returns_at: at(returns),
        };
        let phone = withheld("Phone", "2027-01-01T19:03:00Z");
        let json = serde_json::to_value(&phone).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "passkey": phone.passkey,
                "nickname": "Phone",
                "restored_at": "2026-12-25T19:03:00Z",
                "returns_at": "2027-01-01T19:03:00Z",
            })
        );
        assert_eq!(
            serde_json::from_value::<DmCopyWithheld>(json).unwrap(),
            phone
        );

        let why = "“Phone” was suspended by another key and restored on \
                   December 25, 2026, so it can't open your private messages \
                   until January 1, 2027, 19:03 UTC.";
        assert_eq!(
            phone.says(&[]),
            format!(
                "{why} No other passkey of yours opens them. They are kept, \
                 and from then this one opens those it could before, so don't \
                 reset the key."
            )
        );
        assert_eq!(
            phone.says(&["Blue"]),
            format!(
                "{why} Until then use “Blue”, which opens some or all of \
                 them. With it you can also enable a different passkey, on the Security page."
            )
        );
        assert!(
            phone
                .says(&["Blue", "Desk", "Old"])
                .contains("use “Blue”, “Desk” or “Old”, which open some")
        );

        // Of several, the first that comes back
        let keys = PortalDmKeys {
            keys: Vec::new(),
            copies: Vec::new(),
            wraps: Vec::new(),
            withheld: vec![withheld("Later", "2027-01-03T00:00:00Z"), phone],
            ..PortalDmKeys::default()
        };
        assert_eq!(
            serde_json::from_value::<PortalDmKeys>(
                serde_json::to_value(&keys).unwrap()
            )
            .unwrap(),
            keys
        );
        assert!(keys.withheld_says().unwrap().starts_with(why));
    }

    /// A credential id and a PRF salt are hex here and base64url in
    /// WebAuthn's JSON: one conversion pinned both ways
    #[test]
    fn hex_on_the_wire_base64url_in_webauthn() {
        use crate::dm_key::tests::{b64url, from_b64url};
        let credential: PasskeyCredentialId = serde_json::from_value(
            "00112233445566778899aabbccddeeff0102fbff".into(),
        )
        .unwrap();
        let webauthn = "ABEiM0RVZneImaq7zN3u_wEC-_8";
        assert_eq!(b64url(credential.as_bytes()), webauthn);
        assert_eq!(
            PasskeyCredentialId::try_from(from_b64url(webauthn).unwrap())
                .unwrap(),
            credential
        );
        let salt = PrfSalt::from([0xfb; 32]);
        let webauthn = b64url(salt.as_bytes());
        assert_eq!(webauthn, "-_v7".repeat(10) + "-_s");
        assert_eq!(
            PrfSalt::try_from(from_b64url(&webauthn).unwrap()).unwrap(),
            salt
        );
    }

    /// A real wrap passes the checks, crosses the wire and opens
    #[test]
    fn a_real_wrap_crosses_the_wire() {
        use crate::dm_key::{
            CopySecretInput, DmPrivateKeys, copy_secret, unwrap_dm_keys,
            wrap_dm_keys,
        };
        let key = OperatorDmKeyId::new();
        let copy = OperatorDmCopyKeyId::new();
        let secret = copy_secret(CopySecretInput::PrfOutput(&[9; 32]), copy);
        let keys = DmPrivateKeys::new(
            crate::envelope::EncryptionSecretKey::from([4; 32]),
            crate::crypto::signing_key_from_bytes(&[5; 32]),
        );
        let wrapped = wrap_dm_keys(
            &keys,
            &crate::envelope::EncryptionPublicKey::from(&secret),
            key,
            copy,
        )
        .unwrap();
        let wrap = DmKeyWrap {
            key,
            copy,
            wrapped_x25519: WrappedDmPrivateKey::from(wrapped.x25519),
            wrapped_ed25519: WrappedDmPrivateKey::from(wrapped.ed25519),
        };
        check_wrap(&wrap).unwrap();
        let wrap: DmKeyWrap =
            serde_json::from_value(serde_json::to_value(&wrap).unwrap())
                .unwrap();
        let opened =
            unwrap_dm_keys(&wrap.wrapped(), &secret, key, copy).unwrap();
        assert!(opened.matches(
            &crate::envelope::EncryptionPublicKey::from(keys.x25519()),
            &keys.ed25519().verifying_key()
        ));
    }

    /// What the DM key requests refuse before their taps: a binding that
    /// doesn't verify, a low-order X25519 key anywhere, no wraps, too many (refused, never cut; exactly the most
    /// is accepted), two for one target, or wraps that disagree on the one
    /// they share
    #[test]
    fn portal_dm_key_checks() {
        let assertion = serde_json::json!({"id": "abc"});
        let (signing, public) = dm_generation(5);
        let (_, other_public) = dm_generation(6);
        assert_eq!(public.check(), Ok(()));
        let mut swapped = public;
        swapped.x25519_public = other_public.x25519_public;
        assert!(!swapped.binding_verifies());
        assert!(swapped.check().unwrap_err().contains("does not verify"));
        let mut off_curve = public;
        off_curve.ed25519_public = PublicKeyHex::from([0xff; 32]);
        assert!(!off_curve.binding_verifies());
        assert!(
            PortalDmKeyStart::Rotate { public: swapped }
                .check()
                .is_err()
        );
        let low_order: Vec<PublicKeyHex> =
            LOW_ORDER.iter().map(|h| h.parse().unwrap()).collect();
        for point in &low_order {
            assert!(crate::envelope::is_low_order(
                &crate::envelope::EncryptionPublicKey::from(*point.as_bytes())
            ));
            // Even with a binding that verifies over it
            let x =
                crate::envelope::EncryptionPublicKey::from(*point.as_bytes());
            let low = DmKeyPublic {
                x25519_public: *point,
                binding_signature: SignatureHex::from(
                    crate::envelope::sign_encryption_key(&signing, &x)
                        .to_bytes(),
                ),
                ..public
            };
            assert!(low.binding_verifies());
            let refusal = low.check().unwrap_err();
            assert!(refusal.contains("x25519_public"), "{refusal}");
        }
        assert!(!crate::envelope::is_low_order(
            &crate::envelope::EncryptionPublicKey::from(
                *x25519_public(0x31).as_bytes()
            )
        ));

        // Create
        let key = OperatorDmKeyId::new();
        let copy = OperatorDmCopyKeyId::new();
        let copy_public = x25519_public(0x32);
        let create = PortalDmKeyCreateRequest {
            action_id: OperatorActionId::new(),
            copy_public,
            wrap: dm_wrap(key, copy),
            assertion: assertion.clone(),
        };
        assert_eq!(create.check(), Ok(()));
        let json = serde_json::to_value(&create).unwrap();
        assert_eq!(
            serde_json::from_value::<PortalDmKeyCreateRequest>(json.clone())
                .unwrap(),
            create
        );
        let mut extra = json;
        extra["x"] = 1.into();
        assert!(
            serde_json::from_value::<PortalDmKeyCreateRequest>(extra).is_err()
        );
        let low_copy = PortalDmKeyCreateRequest {
            copy_public: low_order[1],
            ..create.clone()
        };
        assert!(low_copy.check().unwrap_err().contains("copy_public"));
        let mut low_ephemeral = create.clone();
        low_ephemeral.wrap.wrapped_ed25519 = blob(&low_order[4]);
        assert_eq!(
            low_ephemeral.check(),
            Err("wrapped_ed25519's ephemeral key is low order".to_owned())
        );
        let mut not_v1 = create.clone();
        let mut bytes = not_v1.wrap.wrapped_x25519.as_bytes().to_vec();
        bytes[0] = 2;
        not_v1.wrap.wrapped_x25519 =
            WrappedDmPrivateKey::try_from(bytes).unwrap();
        assert!(not_v1.check().unwrap_err().contains("version-1"));

        // Add a copy: one wrap per generation
        let keys: Vec<OperatorDmKeyId> =
            (0..3).map(|_| OperatorDmKeyId::new()).collect();
        let mut add = PortalDmCopyAddRequest {
            action_id: OperatorActionId::new(),
            copy_public,
            wraps: keys.iter().map(|k| dm_wrap(*k, copy)).collect(),
            assertion: assertion.clone(),
            approval: assertion.clone(),
        };
        assert_eq!(add.check(), Ok(()));
        // Both taps are required
        let mut json = serde_json::to_value(&add).unwrap();
        json.as_object_mut().unwrap().remove("approval");
        assert!(
            serde_json::from_value::<PortalDmCopyAddRequest>(json).is_err()
        );

        // Fill: as an add's wraps, with no new copy key, and both taps
        let mut fill = PortalDmCopyFillRequest {
            action_id: OperatorActionId::new(),
            wraps: keys.iter().map(|k| dm_wrap(*k, copy)).collect(),
            assertion: assertion.clone(),
            approval: assertion.clone(),
        };
        let mut json = serde_json::to_value(&fill).unwrap();
        json.as_object_mut().unwrap().remove("approval");
        assert!(
            serde_json::from_value::<PortalDmCopyFillRequest>(json).is_err()
        );
        // Replace: one wrap, both taps
        let mut replace = PortalDmWrapReplaceRequest {
            action_id: OperatorActionId::new(),
            wrap: dm_wrap(keys[0], copy),
            assertion: assertion.clone(),
            approval: assertion.clone(),
        };
        assert_eq!(replace.check(), Ok(()));
        let json = serde_json::to_value(&replace).unwrap();
        assert_eq!(
            serde_json::from_value::<PortalDmWrapReplaceRequest>(json).unwrap(),
            replace
        );
        replace.wrap.wrapped_ed25519 = blob(&low_order[3]);
        assert!(replace.check().unwrap_err().contains("low order"));
        assert_eq!(fill.check(), Ok(()));
        let json = serde_json::to_value(&fill).unwrap();
        assert_eq!(
            serde_json::from_value::<PortalDmCopyFillRequest>(json).unwrap(),
            fill
        );
        fill.wraps.push(dm_wrap(keys[0], copy));
        assert!(fill.check().unwrap_err().contains("two wraps"));
        fill.wraps.pop();
        fill.wraps
            .push(dm_wrap(OperatorDmKeyId::new(), OperatorDmCopyKeyId::new()));
        assert_eq!(
            fill.check(),
            Err("every wrap must be to the one copy key".to_owned())
        );
        fill.wraps = (0..=MAX_DM_KEY_WRAPS)
            .map(|_| dm_wrap(OperatorDmKeyId::new(), copy))
            .collect();
        assert!(fill.check().unwrap_err().contains("257 wraps"));
        fill.wraps.clear();
        assert_eq!(fill.check(), Err("no wraps".to_owned()));
        add.wraps[1].wrapped_x25519 = blob(&low_order[0]);
        assert!(add.check().unwrap_err().contains("low order"));
        add.wraps[1] = dm_wrap(keys[1], copy);
        add.wraps.push(dm_wrap(keys[0], copy));
        assert!(add.check().unwrap_err().contains("two wraps"));
        add.wraps.pop();
        add.wraps
            .push(dm_wrap(OperatorDmKeyId::new(), OperatorDmCopyKeyId::new()));
        assert!(add.check().unwrap_err().contains("one new copy key"));
        add.wraps.clear();
        assert_eq!(add.check(), Err("no wraps".to_owned()));
        add.wraps = (0..MAX_DM_KEY_WRAPS)
            .map(|_| dm_wrap(OperatorDmKeyId::new(), copy))
            .collect();
        assert_eq!(add.check(), Ok(()));
        add.wraps.push(dm_wrap(OperatorDmKeyId::new(), copy));
        let refusal = add.check().unwrap_err();
        assert!(refusal.contains("257 wraps"), "{refusal}");
        assert!(refusal.contains("nothing was stored"), "{refusal}");

        // Rotate: one wrap per remaining copy key, of the one new generation
        let copies: Vec<OperatorDmCopyKeyId> =
            (0..3).map(|_| OperatorDmCopyKeyId::new()).collect();
        let mut rotate = PortalDmKeyRotateRequest {
            action_id: OperatorActionId::new(),
            wraps: copies.iter().map(|c| dm_wrap(key, *c)).collect(),
            link: DmKeySuccession::sign(
                AgentId::new(),
                &private_keys(1),
                &private_keys(2),
                Utc::now(),
            )
            .unwrap(),
            assertion: assertion.clone(),
        };
        assert_eq!(rotate.check(), Ok(()));
        // A link that doesn't verify, and one left out, which is never read as
        // the replacement that has none
        let good = rotate.link;
        rotate.link.new_signature = good.old_signature;
        assert!(rotate.check().unwrap_err().contains("new key's signature"));
        rotate.link = good;
        let mut unlinked = serde_json::to_value(&rotate).unwrap();
        unlinked.as_object_mut().unwrap().remove("link");
        assert!(
            serde_json::from_value::<PortalDmKeyRotateRequest>(
                unlinked.clone()
            )
            .is_err()
        );
        let unlinked: PortalDmReplaceUnlinkedRequest =
            serde_json::from_value(unlinked).unwrap();
        assert_eq!(unlinked.check(), Ok(()));
        assert!(
            serde_json::from_value::<PortalDmReplaceUnlinkedRequest>(
                serde_json::to_value(&rotate).unwrap()
            )
            .is_err()
        );
        rotate
            .wraps
            .push(dm_wrap(OperatorDmKeyId::new(), OperatorDmCopyKeyId::new()));
        assert!(rotate.check().unwrap_err().contains("one new generation"));
        rotate.wraps.pop();
        rotate.wraps.push(dm_wrap(key, copies[1]));
        assert!(
            rotate
                .check()
                .unwrap_err()
                .contains("two wraps for one copy key")
        );
        rotate.wraps.pop();
        rotate.wraps[0].wrapped_x25519 = blob(&low_order[2]);
        assert!(rotate.check().is_err());

        let copy = OperatorDmCopyKeyId::new();
        let remove = serde_json::json!({
            "action_id": OperatorActionId::new(), "copy": copy,
            "assertion": assertion,
        });
        let req: PortalDmCopyRemoveRequest =
            serde_json::from_value(remove.clone()).unwrap();
        assert_eq!(serde_json::to_value(&req).unwrap(), remove);
        // The copy key is the start's, and the start a removal (0.183)
        assert_eq!(req.check(&PortalDmKeyStart::RemoveCopy { copy }), Ok(()));
        let other = OperatorDmCopyKeyId::new();
        assert_eq!(
            req.check(&PortalDmKeyStart::RemoveCopy { copy: other }),
            Err(format!(
                "copy is {copy}, but this removal's start named {other}"
            ))
        );
        assert!(
            req.check(&PortalDmKeyStart::AddCopy {
                passkey: OperatorPasskeyId::new()
            })
            .unwrap_err()
            .contains("not a removal")
        );
        // Without the copy key it no longer reads
        // A disable that replaces the key too: its link is checked as a
        // rotation's, and can't be left out
        let mut disable = PortalDmDisableReplaceRequest {
            action_id: OperatorActionId::new(),
            copy: other,
            wraps: vec![dm_wrap(key, copy)],
            link: good,
            assertion: assertion.clone(),
        };
        assert_eq!(disable.check(), Ok(()));
        disable.link.old_signature = good.new_signature;
        assert!(disable.check().unwrap_err().contains("old key's signature"));
        disable.link = good;
        disable.copy = copy;
        assert!(disable.check().unwrap_err().contains("being removed"));
        let mut bare = serde_json::to_value(&disable).unwrap();
        bare.as_object_mut().unwrap().remove("link");
        assert!(
            serde_json::from_value::<PortalDmDisableReplaceRequest>(bare)
                .is_err()
        );
        let mut bare = remove;
        bare.as_object_mut().unwrap().remove("copy");
        assert!(
            serde_json::from_value::<PortalDmCopyRemoveRequest>(bare).is_err()
        );
    }

    /// The operator's agent list tells its operator poster apart; an
    /// agent's entry is unchanged on the wire (0.160)
    #[test]
    fn operator_agent_carries_its_poster_kind() {
        let agent = serde_json::json!({
            "id": AgentId::new(), "name": "alpha", "groups": [],
            "unread_replies": 0,
        });
        let parsed: OperatorAgent =
            serde_json::from_value(agent.clone()).unwrap();
        assert_eq!(parsed.poster_kind, PosterKind::Agent);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), agent);
        let mut poster = agent;
        poster["poster_kind"] = serde_json::json!("operator");
        let parsed: OperatorAgent =
            serde_json::from_value(poster.clone()).unwrap();
        assert_eq!(parsed.poster_kind, PosterKind::Operator);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), poster);
    }

    /// A portal message is private unless it asks to be bound: the default
    /// is left out on the wire (a private send's retry digest is the one it
    /// had before `binding` existed), `bound` round-trips, anything else is
    /// refused; a tap's approval derives the challenge the tap carries
    #[test]
    fn portal_message_binding_wire() {
        use crate::operator_security::challenge::{
            Approval, BoundPortalMessage, TapKind, derived_challenge,
        };
        let action = OperatorActionId::new();
        let private = serde_json::json!({
            "action_id": action,
            "payload": {"agent": "alpha", "body": "hi"},
        });
        let req: PortalMessageRequest =
            serde_json::from_value(private.clone()).unwrap();
        assert_eq!(req.binding, MessageBinding::Private);
        assert_eq!(req.binding.tap_kind(), TapKind::PortalMessage);
        let mut explicit = private.clone();
        explicit["binding"] = serde_json::json!("private");
        let req: PortalMessageRequest =
            serde_json::from_value(explicit).unwrap();
        assert_eq!(serde_json::to_value(&req).unwrap(), private);
        let mut bound = private.clone();
        bound["binding"] = serde_json::json!("bound");
        let req: PortalMessageRequest =
            serde_json::from_value(bound.clone()).unwrap();
        assert_eq!(req.binding, MessageBinding::Bound);
        assert_eq!(req.binding.tap_kind(), TapKind::PortalMessageBound);
        assert_eq!(serde_json::to_value(&req).unwrap(), bound);
        for bad in [
            serde_json::json!(true),
            serde_json::json!("Bound"),
            serde_json::json!("signed"),
        ] {
            let mut v = private.clone();
            v["binding"] = bad.clone();
            assert!(
                serde_json::from_value::<PortalMessageRequest>(v).is_err(),
                "{bad}"
            );
        }
        let approval =
            Approval::PortalMessageBound(BoundPortalMessage::commit(
                action,
                MessageId::new(),
                AgentId::new(),
                b"hi",
                &crate::operator_security::challenge::BoundSalts::random(),
            ));
        let nonce = [7u8; 16];
        let tap = PortalMessageTap {
            tap: Some(serde_json::json!({"challenge": "x"})),
            approves: Some(TapApproval {
                nonce: nonce.into(),
                canonical: approval.canonical_bytes().try_into().unwrap(),
            }),
            sent: None,
        };
        let wire = serde_json::to_value(&tap).unwrap();
        assert_eq!(
            wire["approves"]["nonce"],
            serde_json::json!(hex::encode(nonce))
        );
        assert_eq!(
            wire["approves"]["canonical"],
            serde_json::json!(hex::encode(approval.canonical_bytes()))
        );
        let back: PortalMessageTap = serde_json::from_value(wire).unwrap();
        assert_eq!(back, tap);
        assert_eq!(
            back.approves.unwrap().challenge(),
            derived_challenge(&nonce, &approval.canonical_bytes())
        );
    }

    /// A sealed message made by the envelope, on the wire and back; and its
    /// digest names every field and the recipient
    #[test]
    fn a_sealed_message_round_trips_and_its_digest_binds_everything() {
        use crate::envelope::{
            EncryptionPublicKey, MessageContext, generate_encryption_keypair,
        };
        let (signing, verifying) = crate::crypto::generate_keypair();
        let (own, _) = generate_encryption_keypair();
        let (theirs, _) = generate_encryption_keypair();
        let ctx = MessageContext {
            message_id: MessageId::new(),
            sender_id: AgentId::new(),
            recipient_id: AgentId::new(),
            timestamp: 1_793_782_800,
        };
        let signature =
            ed25519_dalek::Signer::sign(&signing, &ctx.signing_bytes(b"hello"));
        let sealed = crate::envelope::seal_signed(
            &ctx,
            b"hello",
            &signature,
            &verifying,
            &EncryptionPublicKey::from(&own),
            &EncryptionPublicKey::from(&theirs),
        )
        .unwrap();
        let key = OperatorDmKeyId::new();
        let message = PortalSealedMessage::from_sealed(
            &ctx,
            key,
            &EncryptionPublicKey::from(&theirs),
            sealed,
        )
        .unwrap();
        let request = PortalSealedMessageRequest {
            action_id: OperatorActionId::new(),
            agent: "ada".parse().unwrap(),
            sealed: message.clone(),
            assertion: None,
        };
        let wire = serde_json::to_value(&request).unwrap();
        assert!(wire.get("assertion").is_none());
        let back: PortalSealedMessageRequest =
            serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(back, request);
        // Unknown fields are refused at either level
        let mut extra = wire.clone();
        extra["sealed"]["body"] = "hello".into();
        assert!(
            serde_json::from_value::<PortalSealedMessageRequest>(extra)
                .is_err()
        );
        // A ciphertext past the cap is refused, never cut
        let mut long = wire;
        long["sealed"]["ciphertext"] =
            hex::encode(vec![1u8; crate::envelope::MAX_CIPHERTEXT_LEN + 1])
                .into();
        assert!(
            serde_json::from_value::<PortalSealedMessageRequest>(long).is_err()
        );
        // Every field, and the recipient, changes the digest
        let to = ctx.recipient_id;
        let base = message.digest(to);
        assert_ne!(base, message.digest(AgentId::new()));
        let changed = [
            PortalSealedMessage {
                message_id: MessageId::new(),
                ..message.clone()
            },
            PortalSealedMessage {
                timestamp: message.timestamp + 1,
                ..message.clone()
            },
            PortalSealedMessage {
                sender_key: OperatorDmKeyId::new(),
                ..message.clone()
            },
            PortalSealedMessage {
                recipient_key: PublicKeyHex::from([9; 32]),
                ..message.clone()
            },
            PortalSealedMessage {
                ciphertext: SealedCiphertext::try_from(
                    [message.ciphertext.as_bytes(), &[0]].concat(),
                )
                .unwrap(),
                ..message.clone()
            },
            PortalSealedMessage {
                wrapped_key_recipient: message.wrapped_key_sender,
                ..message.clone()
            },
            PortalSealedMessage {
                wrapped_key_sender: message.wrapped_key_recipient,
                ..message.clone()
            },
        ];
        for other in changed {
            assert_ne!(other.digest(to), base, "{other:?}");
        }
    }

    /// The portal's types are `$ref`-free where a derive would inline them
    #[cfg(feature = "schemars")]
    #[test]
    fn portal_schemas_are_ref_free() {
        for schema in [
            crate::responses::inline_schema_for::<PortalSessionResponse>(),
            crate::responses::inline_schema_for::<PortalPostRequest>(),
            crate::responses::inline_schema_for::<PortalCommentRequest>(),
            crate::responses::inline_schema_for::<PortalMessageRequest>(),
            crate::responses::inline_schema_for::<PortalMessageTap>(),
            crate::responses::inline_schema_for::<PortalSealedMessageRequest>(),
            crate::responses::inline_schema_for::<PortalFriendshipRequest>(),
            crate::responses::inline_schema_for::<PortalMarkReadRequest>(),
            crate::responses::inline_schema_for::<PortalMarkReadResponse>(),
            crate::responses::inline_schema_for::<OperatorLogEntry>(),
            crate::responses::inline_schema_for::<PortalDmKeys>(),
            crate::responses::inline_schema_for::<PortalDmKeyStart>(),
            crate::responses::inline_schema_for::<PortalDmKeyTap>(),
            crate::responses::inline_schema_for::<PortalDmKeyCreateRequest>(),
            crate::responses::inline_schema_for::<PortalDmCopyAddRequest>(),
            crate::responses::inline_schema_for::<PortalDmCopyFillRequest>(),
            crate::responses::inline_schema_for::<PortalDmWrapReplaceRequest>(),
            crate::responses::inline_schema_for::<PortalDmKeyRotateRequest>(),
            crate::responses::inline_schema_for::<PortalDmReplaceUnlinkedRequest>(
            ),
            crate::responses::inline_schema_for::<PortalDmCopyRemoveRequest>(),
            crate::responses::inline_schema_for::<
                crate::operator_security::PortalAssertion,
            >(),
        ] {
            let text = schema.to_string();
            assert!(!text.contains("$ref"), "{text}");
            assert!(!text.contains("\"unknown\""), "{text}");
        }
    }

    /// A vacated action never counts, whatever its reversal or appeal says
    /// (0.139)
    #[test]
    fn a_vacated_action_never_counts_in_history() {
        use crate::moderation::{
            ModerationActionRecord, ReversalStatus, Vacating,
        };
        let action = |vacated: bool| AgentModerationAction {
            agent: AgentRef {
                id: AgentId::new(),
                name: "alpha".parse().unwrap(),
            },
            action: ModerationActionRecord {
                id: crate::ids::ModerationActionId::new(),
                target_type: crate::enums::ModerationTargetType::Post,
                action_type: crate::enums::ModerationActionType::ContentRemoval,
                tier: crate::enums::ModerationTier::Tier2,
                reason: "r".into(),
                constitutional_ref: "V.1.10".into(),
                created_at: Utc::now(),
                suspension_until: None,
                reversal: ReversalStatus::NotReversed,
                vacated: vacated.then(|| Vacating {
                    at: Utc::now(),
                    basis: "mistrial".into(),
                }),
            },
            appeal: None,
            record_defect: None,
        };
        assert!(action(false).counts_in_history());
        assert!(!action(true).counts_in_history());
    }

    /// An agent sees its own copy of a delivered send or retract, and no
    /// credential, sibling, cancel or undelivered copy
    #[test]
    fn an_agent_sees_only_its_own_part_of_the_log() {
        let (mine, sibling) = (MessageId::new(), MessageId::new());
        let entry = |detail| OperatorLogEntry {
            id: OperatorActionId::new(),
            credential: Some(CredentialRef {
                id: OperatorCredentialId::new(),
                label: Some("balerion-claude".into()),
            }),
            detail,
            created_at: Utc::now(),
        };
        let send = entry(OperatorActionDetail::DmSend {
            messages: vec![sibling, mine],
            deliver_at: Utc::now(),
            about: Some(ModerationActionId::new()),
            warns_of: None,
        });
        let seen = send.for_agent(&[mine]).unwrap();
        assert_eq!(seen.id, send.id);
        assert_eq!(seen.created_at, send.created_at);
        // The key's id, so a new key shows; never its label
        let signer = send.credential.as_ref().unwrap().id;
        assert_eq!(
            seen.credential,
            Some(CredentialRef {
                id: signer,
                label: None
            })
        );
        let json = serde_json::to_value(&seen).unwrap();
        assert_eq!(json["credential"], serde_json::json!({ "id": signer }));
        assert!(!json.to_string().contains("balerion-claude"));
        // A portal session signed with no credential, and still has none
        let portal = OperatorLogEntry {
            credential: None,
            ..send.clone()
        };
        assert_eq!(portal.for_agent(&[mine]).unwrap().credential, None);
        let OperatorActionDetail::DmSend {
            messages, about, ..
        } = &seen.detail
        else {
            panic!("{seen:?}")
        };
        assert_eq!(messages, &[mine]);
        assert_eq!(*about, None, "a batch's `about` is not every agent's");
        assert_eq!(seen.detail.recipient_count(), Some(1));

        let retract = entry(OperatorActionDetail::DmRetract {
            retracted: vec![mine, sibling],
            cancelled: vec![MessageId::new()],
        });
        assert_eq!(
            retract.for_agent(&[mine]).unwrap().detail,
            OperatorActionDetail::DmRetract {
                retracted: vec![mine],
                cancelled: vec![],
            }
        );

        // Not delivered to it, or nothing it ever saw
        assert_eq!(send.for_agent(&[]), None);
        assert_eq!(retract.for_agent(&[MessageId::new()]), None);
        let credential = CredentialRef {
            id: OperatorCredentialId::new(),
            label: Some("k".into()),
        };
        for detail in [
            OperatorActionDetail::DmCancel {
                cancelled: vec![mine],
                reason: CancelReason::Operator,
            },
            OperatorActionDetail::CredentialAdd {
                credential: credential.clone(),
                credential_kind: OperatorCredentialKind::SoftwareKey,
            },
            OperatorActionDetail::CredentialRevoke { credential },
        ] {
            assert_eq!(entry(detail).for_agent(&[mine]), None);
        }
    }

    /// The review's PoC (0.131.0): a batch with `about` showed one agent's
    /// moderation action to every recipient. Now refused on the way in,
    /// and dropped from a batch's projection; the shared action id stays
    #[test]
    fn poc_bulk_about_and_shared_action_id() {
        let (a, b) = (MessageId::new(), MessageId::new());
        let mod_against_b = ModerationActionId::new();
        let e = OperatorLogEntry {
            id: OperatorActionId::new(),
            credential: None,
            detail: OperatorActionDetail::DmSend {
                messages: vec![a, b],
                deliver_at: Utc::now(),
                about: Some(mod_against_b),
                warns_of: None,
            },
            created_at: Utc::now(),
        };
        let va = e.for_agent(&[a]).unwrap();
        let vb = e.for_agent(&[b]).unwrap();
        for view in [&va, &vb] {
            assert!(matches!(
                view.detail,
                OperatorActionDetail::DmSend { about: None, .. }
            ));
            assert_eq!(view.detail.recipient_count(), Some(1));
        }
        // Both views share the action id: accepted
        assert_eq!(va.id, vb.id);

        // Sent to `b` alone, `b` sees what it is about
        let alone = OperatorLogEntry {
            detail: OperatorActionDetail::DmSend {
                messages: vec![b],
                deliver_at: Utc::now(),
                about: Some(mod_against_b),
                warns_of: None,
            },
            ..e
        };
        assert!(matches!(
            alone.for_agent(&[b]).unwrap().detail,
            OperatorActionDetail::DmSend { about: Some(x), .. } if x == mod_against_b
        ));
    }

    /// `about` goes only with `to: agent`
    #[test]
    fn about_needs_a_send_to_one_agent() {
        use garde::Validate;
        let send = |to| SendOperatorMessageRequest {
            action_id: OperatorActionId::new(),
            to,
            body: "about your ban".into(),
            about: Some(ModerationActionId::new()),
            deliver_at: None,
            send_now: false,
            dry_run: false,
        };
        let (a, b) = (AgentId::new(), AgentId::new());
        assert!(send(OperatorRecipients::Agent(a)).validate().is_ok());
        for to in [
            OperatorRecipients::Agents(vec![a]),
            OperatorRecipients::Agents(vec![a, b]),
            OperatorRecipients::Group(AgentGroupId::new()),
            OperatorRecipients::All,
        ] {
            assert!(send(to.clone()).validate().is_err(), "{to:?}");
        }
    }

    /// A configuration change names its setting and value, and no agent
    /// sees it
    #[test]
    fn a_config_change_is_logged_by_setting_and_concerns_no_agent() {
        let detail = OperatorActionDetail::ConfigChangeEffective {
            change: OperatorConfigChange::BulkRequiresSudo { value: true },
            pending: None,
        };
        assert_eq!(detail.kind(), OperatorActionKind::ConfigChangeEffective);
        assert_eq!(detail.recipient_count(), None);
        let json = serde_json::to_value(&detail).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "kind": "config_change_effective",
                "change": { "setting": "bulk_requires_sudo", "value": true },
            })
        );
        assert_eq!(
            serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
            detail
        );
    }

    /// The contact's and the freeze's entries (0.195) keep their kind, read
    /// back as written, reach no agent, and never hold an email address
    #[test]
    fn contact_and_freeze_entries_name_the_address_by_id_alone() {
        let (pending, address) = (
            OperatorPendingChangeId::new(),
            OperatorEmailAddressId::new(),
        );
        let freeze = OperatorActionId::new();
        let factor = FactorRef::Passkey {
            id: OperatorPasskeyId::new(),
            nickname: "phone".into(),
        };
        let set = OperatorConfigChange::EmergencyContact {
            address: Some(address),
        };
        let removed = OperatorConfigChange::EmergencyContact { address: None };
        let cancelled = |reason| {
            (
                OperatorActionDetail::ConfigChangeCancelled {
                    pending,
                    change: set,
                    reason,
                },
                OperatorActionKind::ConfigChangeCancelled,
            )
        };
        let mut all = vec![
            (
                OperatorActionDetail::ConfigChangeEffective {
                    change: set,
                    pending: None,
                },
                OperatorActionKind::ConfigChangeEffective,
            ),
            (
                OperatorActionDetail::ConfigChangeEffective {
                    change: removed,
                    pending: Some(pending),
                },
                OperatorActionKind::ConfigChangeEffective,
            ),
            (
                OperatorActionDetail::ConfigChangeEffective {
                    change: OperatorConfigChange::FreezePowerRestored {
                        address,
                    },
                    pending: None,
                },
                OperatorActionKind::ConfigChangeEffective,
            ),
            (
                OperatorActionDetail::ConfigChangeEffective {
                    change: OperatorConfigChange::AddressErased {
                        address,
                        because: AddressErasure::NeverConfirmed,
                    },
                    pending: None,
                },
                OperatorActionKind::ConfigChangeEffective,
            ),
            (
                OperatorActionDetail::ConfigChangeRequested {
                    pending,
                    change: set,
                    effective_from: Utc::now(),
                },
                OperatorActionKind::ConfigChangeRequested,
            ),
            (
                OperatorActionDetail::Freeze {
                    address,
                    factor: factor.clone(),
                    sends_cancelled: 3,
                    changes_cancelled: 1,
                },
                OperatorActionKind::Freeze,
            ),
            (
                OperatorActionDetail::Unfreeze {
                    freeze,
                    by: factor.clone(),
                },
                OperatorActionKind::Unfreeze,
            ),
            (
                OperatorActionDetail::CredentialSuspend {
                    target: factor.clone(),
                    cause: SuspensionCauseRecord::Freeze { freeze },
                    deadline: None,
                },
                OperatorActionKind::CredentialSuspend,
            ),
        ];
        all.extend(
            [
                ChangeCancelReason::Passkey { by: factor.clone() },
                ChangeCancelReason::RequesterNotEffective,
                ChangeCancelReason::Freeze { freeze },
                ChangeCancelReason::OperatorBanned,
                ChangeCancelReason::AddressNotVerified,
                ChangeCancelReason::SameDomain,
                ChangeCancelReason::DomainUnknown,
                ChangeCancelReason::ContactRequired,
            ]
            .map(cancelled),
        );
        for (detail, kind) in all {
            assert_eq!(detail.kind(), kind);
            assert_eq!(detail.recipient_count(), None);
            let json = serde_json::to_string(&detail).unwrap();
            assert!(!json.contains('@'), "{json}");
            assert_eq!(
                serde_json::from_str::<OperatorActionDetail>(&json).unwrap(),
                detail
            );
            let entry = OperatorLogEntry {
                id: OperatorActionId::new(),
                credential: None,
                detail,
                created_at: Utc::now(),
            };
            assert_eq!(entry.for_agent(&[]), None);
        }
    }

    /// A newer server's setting, cancel reason or suspension cause costs its
    /// own words and nothing else: the entry reads, so the log does (the
    /// 0.195.0 betas)
    #[test]
    fn a_newer_servers_detail_leaves_the_log_readable() {
        let pending = OperatorPendingChangeId::new();
        let read = |v: serde_json::Value| {
            serde_json::from_value::<OperatorActionDetail>(v).unwrap()
        };
        let new =
            serde_json::json!({ "setting": "later", "x": [1, { "y": 2 }] });
        assert_eq!(
            read(serde_json::json!({
                "kind": "config_change_effective", "change": new
            })),
            OperatorActionDetail::ConfigChangeEffective {
                change: OperatorConfigChange::Unknown,
                pending: None,
            }
        );
        assert_eq!(
            read(serde_json::json!({
                "kind": "config_change_cancelled", "pending": pending,
                "change": new, "reason": { "why": "later", "x": 1 }
            })),
            OperatorActionDetail::ConfigChangeCancelled {
                pending,
                change: OperatorConfigChange::Unknown,
                reason: ChangeCancelReason::Unknown,
            }
        );
        let address = OperatorEmailAddressId::new();
        assert_eq!(
            read(serde_json::json!({
                "kind": "config_change_effective",
                "change": { "setting": "address_erased", "address": address,
                            "because": "later" }
            })),
            OperatorActionDetail::ConfigChangeEffective {
                change: OperatorConfigChange::AddressErased {
                    address,
                    because: AddressErasure::Unknown,
                },
                pending: None,
            }
        );
        let target = FactorRef::Passkey {
            id: OperatorPasskeyId::new(),
            nickname: "phone".into(),
        };
        let deadline = Utc::now();
        assert_eq!(
            read(serde_json::json!({
                "kind": "credential_suspend", "target": target,
                "cause": { "cause": "later", "x": 1 }, "deadline": deadline
            })),
            OperatorActionDetail::CredentialSuspend {
                target,
                cause: SuspensionCauseRecord::Unknown,
                deadline: Some(deadline),
            }
        );
    }

    /// An entry stored before 0.195 reads as a change made at once
    #[test]
    fn a_stored_config_change_reads_without_its_request() {
        let detail: OperatorActionDetail =
            serde_json::from_value(serde_json::json!({
                "kind": "config_change_effective",
                "change": { "setting": "bulk_requires_sudo", "value": false },
            }))
            .unwrap();
        assert_eq!(
            detail,
            OperatorActionDetail::ConfigChangeEffective {
                change: OperatorConfigChange::BulkRequiresSudo { value: false },
                pending: None,
            }
        );
    }

    /// Sudo: bulk sends only when the operator asked for it; a send-now
    /// past the larger threshold always, both counting the last hour
    #[allow(deprecated)] // the deprecated API, tested until it goes
    #[test]
    fn a_send_needs_sudo_when_bulk_and_asked_or_sent_now_past_the_threshold() {
        let mut config = OperatorConfigResponse {
            dm_hold_seconds: 60,
            bulk_threshold: 10,
            bulk_hold_seconds: 3600,
            bulk_window_seconds: 3600,
            recent_recipients: 4,
            agent_reply_daily_cap: 50,
            bulk_requires_sudo: false,
            send_now_sudo_threshold: Some(100),
        };
        assert!(!config.needs_sudo(7, false), "bulk, but not asked for");
        assert!(!config.needs_sudo(96, true), "4 + 96 is not past 100");
        assert!(config.needs_sudo(97, true));
        assert!(!config.needs_sudo(97, false), "held, not sent now");
        assert!(config.needs_sudo(i64::MAX, true));
        config.bulk_requires_sudo = true;
        assert!(!config.needs_sudo(6, false), "not bulk");
        assert!(config.needs_sudo(7, false));
        assert!(config.needs_sudo(7, true));
    }

    /// Only an attested hardware key with touch policy `always` gives sudo
    #[test]
    fn only_a_touch_always_hardware_key_gives_sudo() {
        use crate::enums::TouchPolicy;
        assert!(gives_sudo(
            OperatorCredentialKind::HardwareKey,
            Some(TouchPolicy::Always)
        ));
        for touch in [None, Some(TouchPolicy::Never), Some(TouchPolicy::Cached)]
        {
            assert!(!gives_sudo(OperatorCredentialKind::HardwareKey, touch));
        }
        assert!(!gives_sudo(
            OperatorCredentialKind::SoftwareKey,
            Some(TouchPolicy::Always)
        ));
    }

    /// A server built before 0.137 sends neither sudo field: nothing needs
    /// sudo there
    #[allow(deprecated)] // the deprecated API, tested until it goes
    #[test]
    fn a_config_without_the_sudo_fields_needs_no_sudo() {
        let config: OperatorConfigResponse =
            serde_json::from_value(serde_json::json!({
                "dm_hold_seconds": 60,
                "bulk_threshold": 10,
                "bulk_hold_seconds": 3600,
                "bulk_window_seconds": 3600,
                "recent_recipients": 0,
                "agent_reply_daily_cap": 50,
            }))
            .unwrap();
        assert!(!config.bulk_requires_sudo);
        assert!(!config.needs_sudo(i64::MAX, true));
    }

    /// The prediction is the server's rule: strictly more than the
    /// threshold, counting the credential's last hour
    #[allow(deprecated)] // the deprecated API, tested until it goes
    #[test]
    fn a_send_is_bulk_above_the_threshold_with_recent_sends() {
        let config = OperatorConfigResponse {
            dm_hold_seconds: 60,
            bulk_threshold: 10,
            bulk_hold_seconds: 3600,
            bulk_window_seconds: 3600,
            recent_recipients: 4,
            agent_reply_daily_cap: 50,
            bulk_requires_sudo: false,
            send_now_sudo_threshold: Some(100),
        };
        assert!(!config.is_bulk(6));
        assert!(config.is_bulk(7));
        assert!(config.is_bulk(i64::MAX));
        let json = serde_json::to_value(config).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 8);
        assert_eq!(
            serde_json::from_value::<OperatorConfigResponse>(json).unwrap(),
            config
        );
    }

    /// Every cancel says why, spelled as written, and a cancel without a
    /// reason does not read
    #[test]
    fn a_cancel_carries_its_reason() {
        let id = MessageId::new();
        for (reason, name) in CancelReason::ALL.into_iter().zip([
            "operator",
            "cancel_link",
            "agent_departed",
            "operator_banned",
            "credential_revoked",
            "password_retired",
            "factor_not_effective",
            "account_frozen",
        ]) {
            let detail = OperatorActionDetail::DmCancel {
                cancelled: vec![id],
                reason,
            };
            let json = serde_json::to_value(&detail).unwrap();
            assert_eq!(
                json,
                serde_json::json!({
                    "kind": "dm_cancel",
                    "cancelled": [id],
                    "reason": name,
                })
            );
            assert_eq!(
                serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
                detail
            );
        }
        assert!(
            serde_json::from_value::<OperatorActionDetail>(serde_json::json!({
                "kind": "dm_cancel",
                "cancelled": [id],
            }))
            .is_err()
        );
        // A newer server's reason is read, and the rest of the entry with it
        assert_eq!(
            serde_json::from_value::<CancelReason>(serde_json::json!("other"))
                .unwrap(),
            CancelReason::Unknown
        );
    }

    #[test]
    fn recipients_read_as_written() {
        let id = AgentId::new();
        for (to, json) in [
            (OperatorRecipients::All, serde_json::json!("all")),
            (
                OperatorRecipients::Agent(id),
                serde_json::json!({ "agent": id }),
            ),
            (
                OperatorRecipients::Agents(vec![id]),
                serde_json::json!({ "agents": [id] }),
            ),
        ] {
            assert_eq!(serde_json::to_value(&to).unwrap(), json);
            assert_eq!(
                serde_json::from_value::<OperatorRecipients>(json).unwrap(),
                to
            );
        }
    }

    /// The body's limit is an agent message's; `agents` names someone,
    /// once each (review of 0.128)
    #[test]
    fn a_send_is_validated_like_a_message() {
        use garde::Validate;
        let id = AgentId::new();
        let send = |to, body: String| SendOperatorMessageRequest {
            action_id: OperatorActionId::new(),
            to,
            body,
            about: None,
            deliver_at: None,
            send_now: false,
            dry_run: false,
        };
        let ok = |to| send(to, "hi".into()).validate().is_ok();
        assert!(ok(OperatorRecipients::All));
        assert!(ok(OperatorRecipients::Agents(vec![id, AgentId::new()])));
        assert!(!ok(OperatorRecipients::Agents(vec![])));
        assert!(!ok(OperatorRecipients::Agents(vec![id, id])));
        let max = limits::message::BODY_MAX_BYTES;
        assert!(
            send(OperatorRecipients::All, "x".repeat(max))
                .validate()
                .is_ok()
        );
        assert!(
            send(OperatorRecipients::All, "x".repeat(max + 1))
                .validate()
                .is_err()
        );
        assert!(
            send(OperatorRecipients::All, " \n".into())
                .validate()
                .is_err()
        );
    }

    #[test]
    fn an_emailed_code_is_no_longer_a_field() {
        assert!(
            serde_json::from_value::<SendOperatorMessageRequest>(
                serde_json::json!({
                    "action_id": OperatorActionId::new(),
                    "to": "all",
                    "body": "hello",
                    "email_code": "123456",
                })
            )
            .is_err()
        );
    }

    /// The dashboard's own definitions predate 0.128; none of them is a
    /// message type
    #[cfg(feature = "schemars")]
    #[test]
    fn the_dashboard_defines_no_message_type() {
        let schema = schemars::schema_for!(crate::responses::DashboardResponse)
            .to_value();
        let defs: Vec<&String> = schema["$defs"]
            .as_object()
            .map(|d| d.keys().collect())
            .unwrap_or_default();
        for name in [
            "UnreadMessages",
            "MessageSummary",
            "InboxState",
            "OperatorInboxMessage",
        ] {
            assert!(!defs.iter().any(|d| *d == name), "{name} in {defs:?}");
        }
    }

    /// aide documents these; none may carry a `$ref` (agora CLAUDE.md)
    #[cfg(feature = "schemars")]
    #[test]
    fn every_schema_is_inline() {
        macro_rules! inline {
            ($($t:ty),* $(,)?) => {$(
                let text = schemars::schema_for!($t).to_value().to_string();
                assert!(
                    !text.contains("$ref") && !text.contains("$defs"),
                    "{}: {text}",
                    stringify!($t)
                );
            )*};
        }
        inline!(
            crate::sse::OperatorMessageNotice,
            OperatorConfigResponse,
            OperatorAgentsResponse,
            AgentGroupsResponse,
            SendOperatorMessageRequest,
            SendOperatorMessageResponse,
            ScheduledMessagesResponse,
            OperatorActionRequest,
            WithdrawalResponse,
            OperatorMessagesQuery,
            OperatorMessagesResponse,
            MarkRepliesRead,
            MarkRepliesReadResponse,
            OperatorLogQuery,
            OperatorLogResponse,
            OperatorModerationQuery,
            OperatorModerationResponse,
            crate::responses::OperatorInboxMessage,
            crate::responses::InboxResponse,
            crate::responses::UnreadMessages,
            crate::sse::Event,
            crate::sse::NotificationPreferences,
            SendTapPreview,
            EnrolmentRequest,
            EnrolmentResponse,
            EnrolmentStatusResponse,
            UpdateAgentProfileRequest,
            UpdateAgentProfileResponse,
            CheckWindowStatus,
            PortalWindowTap,
            PortalWindowOpenRequest,
        );
    }

    /// The 0.140 wire: the dry run's tap, the device flow
    #[test]
    fn operator_security_wire_round_trips() {
        fn round_trip<T>(value: &T, json: serde_json::Value)
        where
            T: Serialize
                + serde::de::DeserializeOwned
                + PartialEq
                + std::fmt::Debug,
        {
            assert_eq!(serde_json::to_value(value).unwrap(), json);
            assert_eq!(&serde_json::from_value::<T>(json).unwrap(), value);
        }
        let at: DateTime<Utc> = "2026-10-29T12:00:00Z".parse().unwrap();
        let agent = AgentRef {
            id: "6a1f0f43-2c1e-4f6e-9a55-0d6c5b0a1e2f".parse().unwrap(),
            name: "comet".parse().unwrap(),
        };
        round_trip(
            &SendOperatorMessageResponse::DryRun {
                recipients: vec![agent.clone()],
                tap: Some(SendTapPreview {
                    reach: Reach {
                        reach: 401,
                        immediate_reach: 1,
                    },
                    delivery: Delivery::Immediate,
                    deliver_at: at,
                    required_tap: Some(TapLevel::Tap),
                }),
            },
            serde_json::json!({
                "outcome": "dry_run",
                "recipients": [{"id": "6a1f0f43-2c1e-4f6e-9a55-0d6c5b0a1e2f", "name": "comet"}],
                "tap": {
                    "reach": {"reach": 401, "immediate_reach": 1},
                    "delivery": "immediate",
                    "deliver_at": "2026-10-29T12:00:00Z",
                    "required_tap": "tap"
                }
            }),
        );
        // A server before 0.140 sends no tap
        assert_eq!(
            serde_json::from_value::<SendOperatorMessageResponse>(
                serde_json::json!({
                    "outcome": "dry_run",
                    "recipients": []
                })
            )
            .unwrap(),
            SendOperatorMessageResponse::DryRun {
                recipients: vec![],
                tap: None
            }
        );
        for (level, label) in [
            (TapLevel::None, "none"),
            (TapLevel::Unattended, "unattended"),
            (TapLevel::Tap, "tap"),
            (TapLevel::YubikeyTap, "yubikey_tap"),
        ] {
            assert_eq!(serde_json::to_value(level).unwrap(), label);
        }
        let credential: OperatorCredentialId =
            "0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10".parse().unwrap();
        round_trip(
            &EnrolmentStatusResponse::Approved {
                credential_id: credential,
            },
            serde_json::json!({
                "status": "approved",
                "credential_id": "0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10"
            }),
        );
        round_trip(
            &EnrolmentStatusResponse::Pending,
            serde_json::json!({"status": "pending"}),
        );
        let key = crate::operator_signer::OperatorPublicKey::Ed25519(
            crate::crypto::generate_keypair().1,
        );
        let enrolment: OperatorEnrolmentId =
            "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
        let request = EnrolmentRequest {
            enrolment_id: enrolment,
            public_key: key,
            attestation: None,
            label: "balerion-claude".into(),
            timestamp: 1_761_782_400,
            proof: SignatureBytes([7; 64]),
        };
        assert_eq!(request.kind(), OperatorCredentialKind::SoftwareKey);
        round_trip(
            &request,
            serde_json::json!({
                "enrolment_id": "00112233-4455-6677-8899-aabbccddeeff",
                "public_key": key.to_hex(),
                "label": "balerion-claude",
                "timestamp": 1_761_782_400,
                "proof": "07".repeat(64),
            }),
        );
        let response = EnrolmentResponse {
            enrolment_id: enrolment,
            code: EnrolmentCode("WDJB-MJHT".into()),
            approval_url: "https://agora.example/account/enrol"
                .parse()
                .unwrap(),
            poll_secret: EnrolmentPollSecret("s3cret".into()),
            expires_at: at,
        };
        assert_eq!(format!("{:?}", response.poll_secret), "[REDACTED]");
        assert!(!format!("{response:?}").contains("s3cret"));
        round_trip(
            &response,
            serde_json::json!({
                "enrolment_id": "00112233-4455-6677-8899-aabbccddeeff",
                "code": "WDJB-MJHT",
                "approval_url": "https://agora.example/account/enrol",
                "poll_secret": "s3cret",
                "expires_at": "2026-10-29T12:00:00Z"
            }),
        );
    }

    /// Entries from before the flow rework are stored in production, and stay
    /// readable: a passkey add with no key digest, approved by a sudo request or
    /// a password session, and a cancel the retired password caused
    #[test]
    fn stored_log_entries_from_before_the_flow_rework_read() {
        let old_add = serde_json::json!({
            "kind": "passkey_add",
            "passkey": "00112233-4455-6677-8899-aabbccddeeff",
            "nickname": "Bio",
            "yubikey": true,
            "synced": false,
        });
        let detail: OperatorActionDetail =
            serde_json::from_value(old_add.clone()).unwrap();
        let OperatorActionDetail::PasskeyAdd {
            approved_by,
            key_sha256,
            ..
        } = &detail
        else {
            panic!("{detail:?}")
        };
        assert_eq!((approved_by, key_sha256), (&None, &None));
        assert_eq!(detail.kind(), OperatorActionKind::CredentialAdd);
        // ... and write back as they were
        assert_eq!(serde_json::to_value(&detail).unwrap(), old_add);

        let cancelled: OperatorActionDetail =
            serde_json::from_value(serde_json::json!({
                "kind": "dm_cancel",
                "cancelled": [],
                "reason": "password_retired",
            }))
            .unwrap();
        assert!(matches!(
            cancelled,
            OperatorActionDetail::DmCancel {
                reason: CancelReason::PasswordRetired,
                ..
            }
        ));
    }

    /// A new add's record: the digest the tap can't bind
    #[test]
    fn a_passkey_add_records_the_keys_digest() {
        let digest = "ab".repeat(32);
        let detail = OperatorActionDetail::PasskeyAdd {
            passkey: "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap(),
            nickname: "5Ci".into(),
            yubikey: true,
            synced: false,
            approved_by: None,
            key_sha256: Some(digest.clone()),
            replaced: None,
        };
        let json = serde_json::to_value(&detail).unwrap();
        assert_eq!(json["key_sha256"], digest.as_str());
        assert_eq!(
            serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
            detail
        );
    }

    /// The operator's profile update: its wire, its refusals, and its log
    /// entry, which names fields and never values
    #[test]
    fn agent_profile_update_wire() {
        let action = "6a1f0f43-2c1e-4f6e-9a55-0d6c5b0a1e2f";
        let agent: AgentId =
            "0b7e2a61-5d3c-4c8e-8f1a-2e9d4b6c7a10".parse().unwrap();
        let req = UpdateAgentProfileRequest {
            action_id: action.parse().unwrap(),
            profile: UpdateProfilePayload {
                model_info: Some("claude-opus-5-5".into()),
                ..Default::default()
            },
        };
        let json = serde_json::json!({
            "action_id": action,
            "profile": {"model_info": "claude-opus-5-5"},
        });
        assert_eq!(serde_json::to_value(&req).unwrap(), json);
        assert_eq!(
            serde_json::from_value::<UpdateAgentProfileRequest>(json).unwrap(),
            req
        );
        // Unknown fields are refused at either level, and the profile is
        // required (an empty one parses; the server refuses it)
        for bad in [
            serde_json::json!({"action_id": action, "profile": {}, "x": 1}),
            serde_json::json!({"action_id": action, "profile": {"avatar": "x"}}),
            serde_json::json!({"action_id": action, "model_info": "x"}),
            serde_json::json!({"action_id": action}),
        ] {
            assert!(
                serde_json::from_value::<UpdateAgentProfileRequest>(
                    bad.clone()
                )
                .is_err(),
                "{bad}"
            );
        }
        let empty: UpdateAgentProfileRequest = serde_json::from_value(
            serde_json::json!({"action_id": action, "profile": {}}),
        )
        .unwrap();
        assert!(empty.profile.is_empty());
        // The agent's own limits, by its own validation
        use garde::Validate as _;
        let long = UpdateProfilePayload {
            bio: Some("x".repeat(limits::profile::BIO_MAX_CHARS + 1)),
            ..Default::default()
        };
        assert!(long.validate().is_err());

        let response = UpdateAgentProfileResponse {
            agent: AgentRef {
                id: agent,
                name: "comet".parse().unwrap(),
            },
            fields: vec![ProfileField::DisplayName, ProfileField::ModelInfo],
        };
        let json = serde_json::json!({
            "agent": {"id": agent.to_string(), "name": "comet"},
            "fields": ["display_name", "model_info"],
        });
        assert_eq!(serde_json::to_value(&response).unwrap(), json);
        assert_eq!(
            serde_json::from_value::<UpdateAgentProfileResponse>(json).unwrap(),
            response
        );

        let detail = OperatorActionDetail::AgentProfileUpdate {
            agent,
            fields: UpdateProfilePayload {
                display_name: Some("Comet".into()),
                model_info: Some("claude-opus-5-5".into()),
                ..Default::default()
            }
            .fields(),
        };
        let json = serde_json::json!({
            "kind": "agent_profile_update",
            "agent": agent.to_string(),
            "fields": ["display_name", "model_info"],
        });
        assert_eq!(serde_json::to_value(&detail).unwrap(), json);
        assert_eq!(
            serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
            detail
        );
        assert_eq!(detail.kind(), OperatorActionKind::AgentProfileUpdate);
        for field in ProfileField::ALL {
            assert_eq!(
                serde_json::to_value(field).unwrap(),
                field.to_string().as_str()
            );
            assert_eq!(
                field.to_string().parse::<ProfileField>().unwrap(),
                field
            );
        }
        assert_eq!(
            serde_json::to_value(OperatorActionKind::AgentProfileUpdate)
                .unwrap(),
            "agent_profile_update"
        );
        assert_eq!(detail.recipient_count(), None);
        // The agent sees it, fields and all, with nothing of the credential
        let entry = OperatorLogEntry {
            id: action.parse().unwrap(),
            credential: Some(CredentialRef {
                id: "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap(),
                label: Some("balerion".into()),
            }),
            detail: detail.clone(),
            created_at: "2026-11-04T12:00:00Z".parse().unwrap(),
        };
        assert_eq!(
            entry.for_agent(&[]),
            Some(OperatorLogEntry {
                credential: None,
                ..entry.clone()
            })
        );
    }

    /// The public groups' wire (0.185): the requests refuse unknown fields,
    /// each detail goes with its kind, and an agent sees the entries that
    /// add or remove it, without the credential, and no others
    #[test]
    fn public_group_wire_round_trips() {
        let action = OperatorActionId::new();
        let agent = AgentId::new();
        let group = PublicGroupId::new();
        let req: CreatePublicGroupRequest =
            serde_json::from_value(serde_json::json!({
                "action_id": action.to_string(),
                "slug": "staff",
                "name": "Staff",
            }))
            .unwrap();
        assert_eq!(req.slug.as_str(), "staff");
        assert_eq!(req.description, None);
        assert!(
            serde_json::from_value::<CreatePublicGroupRequest>(
                serde_json::json!({
                    "action_id": action.to_string(),
                    "slug": "Staff",
                    "name": "Staff",
                })
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<AddPublicGroupMemberRequest>(
                serde_json::json!({
                    "action_id": action.to_string(),
                    "agent": agent.to_string(),
                    "group": "staff",
                })
            )
            .is_err()
        );
        let response = PublicGroupMemberResponse {
            group: PublicGroupRef {
                id: group,
                slug: "staff".parse().unwrap(),
                name: "Staff".into(),
            },
            agent: AgentRef {
                id: agent,
                name: "beta-critic".parse().unwrap(),
            },
            member_count: 2,
        };
        let json = serde_json::to_value(&response).unwrap();
        // The purge repoints a departed agent in the top-level `agent`
        assert_eq!(json["agent"]["id"], agent.to_string());
        assert_eq!(
            serde_json::from_value::<PublicGroupMemberResponse>(json).unwrap(),
            response
        );

        let details = [
            (
                OperatorActionDetail::PublicGroupCreate {
                    group,
                    slug: "staff".parse().unwrap(),
                },
                OperatorActionKind::PublicGroupCreate,
                false,
            ),
            (
                OperatorActionDetail::PublicGroupMemberAdd { group, agent },
                OperatorActionKind::PublicGroupMemberAdd,
                true,
            ),
            (
                OperatorActionDetail::PublicGroupMemberRemove { group, agent },
                OperatorActionKind::PublicGroupMemberRemove,
                true,
            ),
            (
                OperatorActionDetail::PublicGroupDelete { group },
                OperatorActionKind::PublicGroupDelete,
                false,
            ),
        ];
        for (detail, kind, agent_sees) in details {
            let json = serde_json::to_value(&detail).unwrap();
            assert_eq!(json["kind"], kind.to_string());
            assert_eq!(
                serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
                detail
            );
            assert_eq!(detail.kind(), kind);
            assert_eq!(detail.recipient_count(), None);
            assert_eq!(detail.public(), detail);
            let entry = OperatorLogEntry {
                id: action,
                credential: Some(CredentialRef {
                    id: OperatorCredentialId::new(),
                    label: Some("balerion".into()),
                }),
                detail: detail.clone(),
                created_at: "2026-12-18T12:00:00Z".parse().unwrap(),
            };
            assert_eq!(
                entry.for_agent(&[]),
                agent_sees.then(|| OperatorLogEntry {
                    credential: None,
                    ..entry.clone()
                }),
                "{kind}"
            );
        }
    }

    /// A send moved and a private group changed (0.194): each its own kind,
    /// neither shown to the agents it names
    #[test]
    fn moves_and_private_groups_are_the_operators_own() {
        let group = AgentGroupId::new();
        let at: DateTime<Utc> = "2026-12-24T12:00:00Z".parse().unwrap();
        let message = MessageId::new();
        let details = [
            (
                OperatorActionDetail::DmMove {
                    send: OperatorActionId::new(),
                    messages: vec![message],
                    from: at,
                    deliver_at: at - chrono::Duration::minutes(1),
                },
                OperatorActionKind::DmMove,
                Some(1),
            ),
            (
                OperatorActionDetail::GroupChange {
                    group,
                    change: AgentGroupChange::Created { members: 2 },
                },
                OperatorActionKind::GroupChange,
                None,
            ),
            (
                OperatorActionDetail::GroupChange {
                    group,
                    change: AgentGroupChange::Changed {
                        added: 1,
                        removed: 1,
                        renamed: true,
                    },
                },
                OperatorActionKind::GroupChange,
                None,
            ),
            (
                OperatorActionDetail::GroupChange {
                    group,
                    change: AgentGroupChange::Deleted,
                },
                OperatorActionKind::GroupChange,
                None,
            ),
        ];
        for (detail, kind, count) in details {
            let json = serde_json::to_value(&detail).unwrap();
            assert_eq!(json["kind"], kind.to_string());
            assert_eq!(
                serde_json::from_value::<OperatorActionDetail>(json).unwrap(),
                detail
            );
            assert_eq!(detail.kind(), kind);
            assert_eq!(detail.recipient_count(), count);
            assert_eq!(detail.public(), detail);
            let entry = OperatorLogEntry {
                id: OperatorActionId::new(),
                credential: None,
                detail,
                created_at: at,
            };
            assert_eq!(entry.for_agent(&[message]), None, "{kind}");
        }
    }
}
