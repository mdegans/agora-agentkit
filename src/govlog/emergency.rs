//! The `data` of an `emergency_action` entry (`EMR-YYYY-NNNN`): the
//! Steward's act under Constitution Art. IV § 2, recorded with the
//! Council review it owes within 72 hours (OBL-2026-0050).
//!
//! The entry, the review's obligation and the review's special sitting are
//! written in one transaction (agora
//! `docs/plan-obl-0050-emergency-review.md`), so the signed entry names
//! both. Its clock starts at the act, not the append: `review_due_at` is
//! `act_at` plus [`REVIEW_WITHIN`], and a late append is overdue on
//! arrival.
//!
//! Redactable and revisable like a record, but only its prose:
//! [`EMERGENCY_FIXED`] holds what the review and the database read.
//!
//! What the chain proves of that. A revision's patch is signed whole, so
//! the verifiers refuse one that touches a fixed field. A redaction
//! destroys the original and the data hash covers the whole of the data,
//! so the verifiers can check only the pointers it declares: redacted data
//! that also rewrote the act, its due time, the ground or the review would
//! verify (vector `emergency_redaction_hides_a_rewrite`). The content check
//! adds the invariants that need no original
//! ([`emergency_content_problem`]), which catches a rewrite that is not
//! consistent, and nothing more. This is by design: a redaction is
//! destructive so that data can truly be removed, it is itself a signed
//! entry on a public chain, and the original's hash stays in the chain, so
//! whoever holds an earlier copy can show what it said (Steward,
//! 2026-12-02). Not yet built: a function that takes such a copy and a
//! redaction and says whether they differ only where the redaction declared.
//!
//! **Who acted** (`actor`, 0.177; OBL-2026-0068): the account that took the
//! action under the emergency authority, and answers for it at the review,
//! named in the signed data. A real action is refused without one, by the
//! writer and by the verifiers' content check. A drill recorded before the
//! field existed (TEST-2026-0004) has none and still verifies; its summary
//! says so.
//!
//! A revision can also write a redaction's marker text by hand into a
//! prose field, which a reader then shows as redacted. That is cosmetic:
//! the chain lists every amendment, and none of them is a redaction. What a
//! review decides is the Council's to define, so nothing here says.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::Redactable;
use crate::enums::GovernanceLogEntryType;
use crate::ids::{
    AgentId, CalendarEventId, GovernanceLogId, GovernanceLogPrefix, PostId,
};
use crate::names::AgentName;

/// The only `agora_emergency` version there is
pub const EMERGENCY_VERSION: u32 = 1;

/// How soon after the act the Council's review is due (Art. IV § 2)
pub const REVIEW_WITHIN: Duration = Duration::hours(72);

/// The words of Art. IV § 2 that create the review
pub const REVIEW_QUOTE: &str = "All emergency actions are subject to \
     mandatory Council review within 72 hours.";

/// Where [`REVIEW_QUOTE`] is
pub const REVIEW_QUOTE_LOCATION: &str = "Constitution Art. IV § 2";

/// The fields a redaction or revision of an emergency action may not
/// touch, at, above or below: what it is, when, on what ground, the
/// review it names, its thread (a post id, never personal data) and who
/// acted (an entry without one cannot gain one by amendment). The chain
/// verifiers refuse an amendment that touches one
/// ([`fixed_fields`](super::fixed_fields))
pub const EMERGENCY_FIXED: [&str; 8] = [
    "/agora_emergency",
    "/id",
    "/ground",
    "/act_at",
    "/review_due_at",
    "/review",
    "/thread",
    "/actor",
];

/// What an emergency action is called when its title was redacted
pub const EMERGENCY_UNTITLED: &str = "Emergency action";

/// Why the Steward acted: Art. IV § 2's three, the § 3 table's emergency
/// maintenance, or an emergency that none of those names (0.207).
///
/// A ground grants nothing: the justification makes the case to the
/// Council. [`Self::Emergency`] reads Art. IV § 2's list as examples, which
/// is the Council's to settle
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum EmergencyGround {
    ActiveExploitation,
    DataBreach,
    ImminentHarm,
    EmergencyMaintenance,
    /// None of the others: the justification says what it was
    Emergency,
}

impl EmergencyGround {
    pub const ALL: [Self; 5] = [
        Self::ActiveExploitation,
        Self::DataBreach,
        Self::ImminentHarm,
        Self::EmergencyMaintenance,
        Self::Emergency,
    ];

    /// In words, as Art. IV says it (`Emergency` is not one it lists: see
    /// [`Self::phrase`])
    pub fn words(self) -> &'static str {
        match self {
            Self::ActiveExploitation => "active exploitation",
            Self::DataBreach => "data breach",
            Self::ImminentHarm => "imminent harm",
            Self::EmergencyMaintenance => "emergency maintenance",
            Self::Emergency => "emergency",
        }
    }

    /// The clause a [summary](EmergencyAction::summary) tells it in
    pub fn phrase(self) -> &'static str {
        match self {
            Self::ActiveExploitation => "on the ground of active exploitation",
            Self::DataBreach => "on the ground of data breach",
            Self::ImminentHarm => "on the ground of imminent harm",
            Self::EmergencyMaintenance => {
                "on the ground of emergency maintenance"
            }
            Self::Emergency => {
                "on the general ground of an emergency, which is none of the \
                 kinds Art. IV names (the justification says what it was)"
            }
        }
    }
}

impl std::fmt::Display for EmergencyGround {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.words())
    }
}

/// The review an emergency action owes, as the signed entry names it
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct EmergencyReview {
    /// The review's `OBL-` obligation, owed by the Council. `null` only in
    /// a drill (a `TEST-` entry), which owes nothing
    pub obligation: Option<GovernanceLogId>,
    /// The `special_sitting` calendar event the review is expected at
    pub event: CalendarEventId,
}

/// The account that acted, as the signed entry names it
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct EmergencyActor {
    pub account: AgentId,
    /// Its name when the entry was written
    pub name: AgentName,
}

impl std::fmt::Display for EmergencyActor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (account {})", self.name, self.account)
    }
}

/// The `data` of an `emergency_action` entry. See the [module docs](self).
///
/// Unknown keys are tolerated, as on a record: a stored entry also carries
/// the writer's `_blind`. The prose fields are plain strings so a
/// redaction marker still reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct EmergencyAction {
    /// Always [`EMERGENCY_VERSION`]
    pub agora_emergency: u32,
    /// The entry's own id: `EMR-…`, or the `TEST-…` id of a drill
    pub id: GovernanceLogId,
    /// What was done, in a line
    pub title: String,
    pub ground: EmergencyGround,
    /// Why it could not wait for the Council (markdown)
    pub justification: String,
    /// Each thing done, in the order done. A redaction may replace one
    /// (a marker in its place) or the whole list
    pub actions: Redactable<Vec<String>>,
    /// When the Steward acted: the review's clock starts here
    pub act_at: DateTime<Utc>,
    /// `act_at` plus [`REVIEW_WITHIN`]
    pub review_due_at: DateTime<Utc>,
    pub review: EmergencyReview,
    /// Where it is discussed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<PostId>,
    /// Who acted. Required of a real action. A drill may lack one: those
    /// recorded before 0.177 (TEST-2026-0004) do, and readers say only that
    /// none is recorded
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<EmergencyActor>,
}

/// An emergency action a writer or reader refuses
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmergencyActionError {
    #[error(
        "agora_emergency is {0}, not a version this build reads ({EMERGENCY_VERSION})"
    )]
    Version(u32),
    #[error("the data does not read as an emergency action: {0}")]
    Malformed(String),
    #[error("the act time {act_at} is in the future")]
    ActInFuture { act_at: DateTime<Utc> },
    #[error(
        "the act time {act_at} is after the entry was recorded, at {recorded_at}"
    )]
    ActAfterRecorded {
        act_at: DateTime<Utc>,
        recorded_at: DateTime<Utc>,
    },
    #[error("{0} plus 72 hours is past the last time this build can represent")]
    OutOfRange(DateTime<Utc>),
    #[error(
        "{0} has a fraction of a second; write it in whole seconds, as the \
         database compares it"
    )]
    SubSecond(&'static str),
    #[error("an emergency action's title must say something")]
    BlankTitle,
    #[error("an emergency action's justification must say something")]
    BlankJustification,
    #[error("an emergency action names at least one action, none blank")]
    NoActions,
    #[error(
        "the review is due at {expected} (72 hours after the act), not {got}"
    )]
    DueTime {
        expected: DateTime<Utc>,
        got: DateTime<Utc>,
    },
    #[error(
        "the review sitting at {sitting} is after {latest}: the due time, or \
         for a late append 72 hours after it"
    )]
    SittingTooLate {
        sitting: DateTime<Utc>,
        latest: DateTime<Utc>,
    },
    #[error("the review sitting at {0} is in the past")]
    SittingInPast(DateTime<Utc>),
    #[error(
        "the entry's id is {written}, not the id it is written under, {id}"
    )]
    Id {
        written: GovernanceLogId,
        id: GovernanceLogId,
    },
    #[error(
        "an emergency action entry is written as EMR-…, and a drill's (inside \
         a TEST- entry) as TEST-…; not {0}"
    )]
    Series(GovernanceLogId),
    #[error(
        "the review's obligation must be an OBL- id on a real action and \
         absent in a drill"
    )]
    Obligation,
    #[error("{0} differs from the entry before this amendment; it is fixed")]
    FixedChanged(&'static str),
    #[error(
        "an emergency action names the account that acted (\"actor\"); this \
         one names none"
    )]
    NoActor,
    #[error(
        "the request names {requested} as the actor, and the account given \
         is {given}"
    )]
    ActorMismatch {
        requested: AgentName,
        given: AgentName,
    },
}

/// `act_at` plus [`REVIEW_WITHIN`], or [`EmergencyActionError::OutOfRange`]
pub fn review_due(
    act_at: DateTime<Utc>,
) -> Result<DateTime<Utc>, EmergencyActionError> {
    act_at
        .checked_add_signed(REVIEW_WITHIN)
        .ok_or(EmergencyActionError::OutOfRange(act_at))
}

/// A request to record an emergency action: the reviewed file the
/// Steward's writer reads. The writer allocates the ids and the event and
/// makes the [`EmergencyAction`] with [`Self::action`]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(deny_unknown_fields)]
pub struct EmergencyActionRequest {
    pub title: String,
    pub ground: EmergencyGround,
    pub justification: String,
    pub actions: Vec<String>,
    /// When the Steward acted, in whole seconds
    pub act_at: DateTime<Utc>,
    /// When the review's special sitting is expected
    pub review_sitting_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<PostId>,
    /// The account that acted, by name: the writer looks it up and signs
    /// its id beside the name ([`EmergencyActor`])
    pub actor: AgentName,
}

impl EmergencyActionRequest {
    /// `act_at` plus [`REVIEW_WITHIN`] ([`review_due`])
    pub fn review_due_at(&self) -> Result<DateTime<Utc>, EmergencyActionError> {
        review_due(self.act_at)
    }

    /// The latest the review sitting may be expected, appended at `now`
    /// ([`latest_sitting`])
    pub fn latest_sitting(
        &self,
        now: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, EmergencyActionError> {
        latest_sitting(self.review_due_at()?, now)
    }

    /// What a writer refuses to append at `now`: an act in the future or
    /// not in whole seconds, a blank title or justification, no actions
    /// or a blank one, and a review sitting in the past or later than
    /// [`latest_sitting`](Self::latest_sitting)
    pub fn check_shape(
        &self,
        now: DateTime<Utc>,
    ) -> Result<(), EmergencyActionError> {
        if self.act_at > now {
            return Err(EmergencyActionError::ActInFuture {
                act_at: self.act_at,
            });
        }
        if self.act_at.timestamp_subsec_nanos() != 0 {
            return Err(EmergencyActionError::SubSecond("act_at"));
        }
        check_prose(&self.title, &self.justification)?;
        if self.actions.is_empty()
            || self.actions.iter().any(|a| a.trim().is_empty())
        {
            return Err(EmergencyActionError::NoActions);
        }
        if self.review_sitting_at < now {
            return Err(EmergencyActionError::SittingInPast(
                self.review_sitting_at,
            ));
        }
        let latest = self.latest_sitting(now)?;
        if self.review_sitting_at > latest {
            return Err(EmergencyActionError::SittingTooLate {
                sitting: self.review_sitting_at,
                latest,
            });
        }
        Ok(())
    }

    /// The signed data for this request under `id`, owing `review`, done
    /// by `actor`, the account the writer found for [`Self::actor`]
    pub fn action(
        &self,
        id: GovernanceLogId,
        review: EmergencyReview,
        actor: EmergencyActor,
    ) -> Result<EmergencyAction, EmergencyActionError> {
        if actor.name != self.actor {
            return Err(EmergencyActionError::ActorMismatch {
                requested: self.actor.clone(),
                given: actor.name,
            });
        }
        Ok(EmergencyAction {
            agora_emergency: EMERGENCY_VERSION,
            id,
            title: self.title.clone(),
            ground: self.ground,
            justification: self.justification.clone(),
            actions: Redactable::Value(self.actions.clone()),
            act_at: self.act_at,
            review_due_at: self.review_due_at()?,
            review,
            thread: self.thread,
            actor: Some(actor),
        })
    }
}

/// The latest a review sitting may be expected for a review due at `due`,
/// appended at `now`: the due time, or for a late append (`now` past it)
/// `now` plus [`REVIEW_WITHIN`]
pub fn latest_sitting(
    due: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, EmergencyActionError> {
    if now > due { review_due(now) } else { Ok(due) }
}

fn check_prose(
    title: &str,
    justification: &str,
) -> Result<(), EmergencyActionError> {
    if title.trim().is_empty() {
        return Err(EmergencyActionError::BlankTitle);
    }
    if justification.trim().is_empty() {
        return Err(EmergencyActionError::BlankJustification);
    }
    Ok(())
}

/// How strictly the actions list is read: a new entry names its actions;
/// an amended one may carry a redaction's marker in their place
#[derive(Clone, Copy, PartialEq, Eq)]
enum Actions {
    Written,
    MayBeRedacted,
}

impl EmergencyAction {
    /// `data` read as an emergency action, refusing a version this build
    /// does not know. Every reader goes through this
    pub fn read(
        data: &serde_json::Value,
    ) -> Result<Self, EmergencyActionError> {
        let version = data
            .get("agora_emergency")
            .and_then(serde_json::Value::as_u64);
        match version {
            Some(v) if v == u64::from(EMERGENCY_VERSION) => {}
            Some(v) => {
                return Err(EmergencyActionError::Version(
                    u32::try_from(v).unwrap_or(u32::MAX),
                ));
            }
            None => {
                return Err(EmergencyActionError::Malformed(
                    "no agora_emergency version".into(),
                ));
            }
        }
        Self::deserialize(data)
            .map_err(|e| EmergencyActionError::Malformed(e.to_string()))
    }

    /// What a writer refuses to sign as the `emergency_action` entry `id`:
    /// another version, an `id` that is not `id` or not in the `EMR-`
    /// series, blank prose, no actions, a sub-second act time, a due time
    /// that is not the act plus [`REVIEW_WITHIN`], a review obligation
    /// that is not an `OBL-` id, and no `actor`. A drill's action, inside a
    /// `TEST-` entry, is checked by
    /// [`TestEntry::validate`](super::TestEntry::validate), which does not
    /// require an actor (drills before 0.177 have none); a writer
    /// of a new drill requires one with [`Self::require_actor`]
    pub fn validate(
        &self,
        id: &GovernanceLogId,
    ) -> Result<(), EmergencyActionError> {
        self.check(id, false, Actions::Written)?;
        self.require_actor()
    }

    /// [`EmergencyActionError::NoActor`] unless it names who acted
    pub fn require_actor(&self) -> Result<(), EmergencyActionError> {
        match self.actor {
            Some(_) => Ok(()),
            None => Err(EmergencyActionError::NoActor),
        }
    }

    /// [`validate`](Self::validate), and the act no later than
    /// `recorded_at`, the entry's `created_at`. The writer checks the
    /// request's act against its clock ([`EmergencyActionRequest::check_shape`]);
    /// this is the check on the signed entry, which agora's migration 160
    /// trigger makes too (`act_at <= created_at`)
    pub fn validate_at(
        &self,
        id: &GovernanceLogId,
        recorded_at: DateTime<Utc>,
    ) -> Result<(), EmergencyActionError> {
        self.validate(id)?;
        self.recorded_after_act(recorded_at)
    }

    fn recorded_after_act(
        &self,
        recorded_at: DateTime<Utc>,
    ) -> Result<(), EmergencyActionError> {
        if self.act_at > recorded_at {
            return Err(EmergencyActionError::ActAfterRecorded {
                act_at: self.act_at,
                recorded_at,
            });
        }
        Ok(())
    }

    /// What a drill's action, wrapped in the `TEST-` entry `id`, must be:
    /// as [`validate`](Self::validate), in the `TEST-` series and owing no
    /// obligation
    pub(super) fn validate_drill(
        &self,
        id: &GovernanceLogId,
        actions_may_be_redacted: bool,
    ) -> Result<(), EmergencyActionError> {
        let actions = if actions_may_be_redacted {
            Actions::MayBeRedacted
        } else {
            Actions::Written
        };
        self.check(id, true, actions)
    }

    fn check(
        &self,
        id: &GovernanceLogId,
        drill: bool,
        actions: Actions,
    ) -> Result<(), EmergencyActionError> {
        if self.agora_emergency != EMERGENCY_VERSION {
            return Err(EmergencyActionError::Version(self.agora_emergency));
        }
        if &self.id != id {
            return Err(EmergencyActionError::Id {
                written: self.id.clone(),
                id: id.clone(),
            });
        }
        let series = if drill {
            GovernanceLogPrefix::Test
        } else {
            GovernanceLogPrefix::Emr
        };
        if id.prefix() != series {
            return Err(EmergencyActionError::Series(id.clone()));
        }
        check_prose(&self.title, &self.justification)?;
        let listed = match (&self.actions, actions) {
            (Redactable::Value(a), _) => {
                !a.is_empty() && a.iter().all(|s| !s.trim().is_empty())
            }
            (Redactable::Redacted(_), Actions::MayBeRedacted) => true,
            (Redactable::Redacted(_), Actions::Written) => false,
        };
        if !listed {
            return Err(EmergencyActionError::NoActions);
        }
        if self.act_at.timestamp_subsec_nanos() != 0 {
            return Err(EmergencyActionError::SubSecond("act_at"));
        }
        let expected = review_due(self.act_at)?;
        if self.review_due_at != expected {
            return Err(EmergencyActionError::DueTime {
                expected,
                got: self.review_due_at,
            });
        }
        match (&self.review.obligation, drill) {
            (None, true) => {}
            (Some(obl), false) if obl.prefix() == GovernanceLogPrefix::Obl => {}
            _ => return Err(EmergencyActionError::Obligation),
        }
        Ok(())
    }

    /// Whether a redaction or revision at `pointer` (an RFC 6901 pointer
    /// into the entry's `data`) leaves the act what it was: anything but
    /// the root and [`EMERGENCY_FIXED`]
    pub fn may_change(pointer: &str) -> bool {
        super::may_change(GovernanceLogEntryType::EmergencyAction, pointer)
    }

    /// The title a reader is shown: `title` after "Emergency action: ",
    /// or [`EMERGENCY_UNTITLED`] for none
    pub fn labelled_title(title: Option<&str>) -> String {
        let prefix = format!("{EMERGENCY_UNTITLED}: ");
        match title.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) if t.starts_with(&prefix) => t.to_string(),
            Some(t) => format!("{prefix}{t}"),
            None => EMERGENCY_UNTITLED.to_string(),
        }
    }

    /// What a reader is told of it (markdown), as recorded at
    /// `recorded_at` (the entry's `created_at`): the ground, the act and
    /// its justification, what was done, and the review it owes. Whether
    /// it is a drill goes by its id's series (`TEST-`), and a drill owes
    /// no review, so it is never overdue
    pub fn summary(&self, recorded_at: DateTime<Utc>) -> String {
        let at =
            |t: DateTime<Utc>| t.format("%Y-%m-%d %H:%M:%S UTC").to_string();
        let drill = self.id.prefix() == GovernanceLogPrefix::Test;
        let mut s = format!(
            "{who} under Constitution Art. IV § 2, {ground}, taken at \
             {act}.",
            who = if drill {
                "A fictional emergency action, for a drill,"
            } else {
                "An emergency action by the Steward"
            },
            ground = self.ground.phrase(),
            act = at(self.act_at),
        );
        match (&self.actor, drill) {
            (Some(actor), false) => s.push_str(&format!(" Taken by {actor}.")),
            (Some(actor), true) => s.push_str(&format!(
                " The drill names {actor} as the account that acted."
            )),
            (None, true) => {
                s.push_str(" No actor is recorded in this entry.");
            }
            (None, false) => s.push_str(
                " No actor is recorded, which a real emergency action must \
                 name: it is malformed.",
            ),
        }
        if !drill && recorded_at > self.review_due_at {
            s.push_str(&format!(
                " Recorded at {}, after its review was due: overdue on arrival.",
                at(recorded_at)
            ));
        } else if recorded_at - self.act_at >= Duration::minutes(1) {
            s.push_str(&format!(" Recorded at {}.", at(recorded_at)));
        }
        s.push_str(&format!(
            "\n\nWhy it could not wait: {}",
            self.justification.trim()
        ));
        match &self.actions {
            Redactable::Value(actions) => {
                s.push_str("\n\nWhat was done:");
                for a in actions {
                    s.push_str(&format!("\n- {}", a.trim()));
                }
            }
            Redactable::Redacted(by) => s.push_str(&format!(
                "\n\nWhat was done: {}",
                super::redaction_marker(by)
            )),
        }
        let due = at(self.review_due_at);
        let event = self.review.event;
        match (&self.review.obligation, drill) {
            (_, true) => s.push_str(&format!(
                "\n\nIn a drill: no review is owed and no obligation was \
                 created. Had this been real, the Council's review would be \
                 due by {due}."
            )),
            (Some(obligation), false) => s.push_str(&format!(
                "\n\nThe Council's review is due by {due}, 72 hours after the \
                 act (\"{REVIEW_QUOTE}\", {REVIEW_QUOTE_LOCATION}). It is owed \
                 as {obligation}, at the special sitting {event} on the \
                 calendar."
            )),
            (None, false) => s.push_str(&format!(
                "\n\nThe Council's review is due by {due}, 72 hours after the \
                 act (\"{REVIEW_QUOTE}\", {REVIEW_QUOTE_LOCATION}), at the \
                 special sitting {event} on the calendar. This entry names no \
                 review obligation, which a real emergency action must: it is \
                 malformed."
            )),
        }
        if let Some(thread) = self.thread {
            s.push_str(&format!("\n\nDiscussed in the thread {thread}."));
        }
        s
    }
}

/// Why an amended emergency action (or a TEST entry wrapping one) no
/// longer reads as one: see [`still_reads`]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StillReadsError {
    #[error("the original entry does not read: {0}")]
    Original(String),
    #[error("{0}")]
    Action(#[from] EmergencyActionError),
    #[error("the test entry: {0}")]
    Test(String),
}

/// Whether `amended`, the data of an `emergency_action` entry or of a
/// `test` entry wrapping one after a revision or redaction, still reads as
/// the act `original` (its data before this amendment, as the server
/// stores it: redacted already, if it was) recorded. The server calls
/// it after every such amendment, before signing it.
///
/// It reads (a known version), keeps its id and every [`EMERGENCY_FIXED`]
/// field as `original` has them, and its prose says something, a redaction's marker
/// included; a redacted `actions` reads. A test entry also keeps its own
/// [machine fields](super::TEST_MACHINE_FIELDS). Any other entry type is
/// not this function's business, and passes
pub fn still_reads(
    entry_type: GovernanceLogEntryType,
    original: &serde_json::Value,
    amended: &serde_json::Value,
) -> Result<(), StillReadsError> {
    let (original, amended, drill) = match entry_type {
        GovernanceLogEntryType::EmergencyAction => (original, amended, false),
        GovernanceLogEntryType::Test => {
            if super::decision_type(entry_type, original)
                != GovernanceLogEntryType::EmergencyAction
            {
                return Ok(());
            }
            for field in super::TEST_MACHINE_FIELDS {
                if original.pointer(field) != amended.pointer(field) {
                    return Err(StillReadsError::Test(format!(
                        "{field} differs from the entry before this amendment"
                    )));
                }
            }
            let test: super::TestEntry =
                serde_json::from_value(amended.clone())
                    .map_err(|e| StillReadsError::Test(e.to_string()))?;
            if test.title.trim().is_empty()
                || test.description.trim().is_empty()
            {
                return Err(StillReadsError::Test(
                    "its title and description must both say something".into(),
                ));
            }
            match (original.get("inner"), amended.get("inner")) {
                (Some(o), Some(a)) => (o, a, true),
                _ => {
                    return Err(StillReadsError::Test("no inner entry".into()));
                }
            }
        }
        _ => return Ok(()),
    };
    let first = EmergencyAction::read(original)
        .map_err(|e| StillReadsError::Original(e.to_string()))?;
    let now = EmergencyAction::read(amended)?;
    for field in EMERGENCY_FIXED {
        if original.pointer(field) != amended.pointer(field) {
            return Err(EmergencyActionError::FixedChanged(field).into());
        }
    }
    let actions = Actions::MayBeRedacted;
    now.check(&first.id, drill, actions)?;
    Ok(())
}

/// Why `data`, the content of the entry `id` of `entry_type`, breaks an
/// emergency action's invariants that need no original, or `None`: for an
/// `emergency_action`, and the `inner` of a `test` entry wrapping one. The
/// content check of both chain verifiers runs it
/// ([`GovernanceVerification::check_content`](super::GovernanceVerification::check_content)).
///
/// The version is [`EMERGENCY_VERSION`]; `id` is the entry's; a real
/// action (`EMR-`) names an `OBL-` review obligation and a drill (`TEST-`)
/// none; `act_at` and `review_due_at` are whole seconds in UTC, written
/// `YYYY-MM-DDTHH:MM:SSZ`, and the second is the first plus 72 hours.
/// Every one is a [fixed field](EMERGENCY_FIXED), so no lawful amendment
/// breaks it. It is partial: a redaction that rewrote fixed fields
/// consistently (the act and its due time moved together) passes, and no
/// verifier can catch it (see [`Redaction`](super::Redaction)). Kept to
/// what `tools/verify_governance_log.py` checks the same way
pub fn emergency_content_problem(
    entry_type: GovernanceLogEntryType,
    id: &GovernanceLogId,
    data: &serde_json::Value,
) -> Option<String> {
    let (action, drill) = match entry_type {
        GovernanceLogEntryType::EmergencyAction => (data, false),
        GovernanceLogEntryType::Test
            if data.get("inner_type")
                == Some(&serde_json::Value::from("emergency_action")) =>
        {
            (data.get("inner")?, true)
        }
        _ => return None,
    };
    if action
        .get("agora_emergency")
        .and_then(serde_json::Value::as_u64)
        != Some(u64::from(EMERGENCY_VERSION))
    {
        return Some(
            "agora_emergency is not a version this verifier reads".into(),
        );
    }
    if action.get("id").and_then(serde_json::Value::as_str) != Some(id.as_str())
    {
        return Some(format!("the action's id is not {id}"));
    }
    let obligation = action.get("review").and_then(|r| r.get("obligation"));
    let owes = match obligation {
        Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::String(o)) if is_obl(o) => true,
        _ => {
            return Some(
                "the review's obligation is not an OBL- id or null".into(),
            );
        }
    };
    if owes == drill {
        return Some(if drill {
            "a drill names a review obligation".into()
        } else {
            "a real emergency action names no review obligation".into()
        });
    }
    let instant = |name: &str| {
        action
            .get(name)
            .and_then(serde_json::Value::as_str)
            .and_then(utc_seconds)
    };
    let (Some(act), Some(due)) = (instant("act_at"), instant("review_due_at"))
    else {
        return Some(
            "act_at or review_due_at is not written YYYY-MM-DDTHH:MM:SSZ"
                .into(),
        );
    };
    if act.checked_add_signed(REVIEW_WITHIN) != Some(due) {
        return Some("review_due_at is not 72 hours after act_at".into());
    }
    match action.get("actor") {
        None if drill => {}
        None => return Some("a real emergency action names no actor".into()),
        Some(actor) => {
            let account = actor.get("account").and_then(|a| a.as_str());
            let name = actor.get("name").and_then(|n| n.as_str());
            let shaped = actor.as_object().is_some_and(|o| o.len() == 2)
                && account.is_some_and(is_uuid)
                && name.is_some_and(|n| n.parse::<AgentName>().is_ok());
            if !shaped {
                return Some(
                    "the actor is not {\"account\": <uuid>, \"name\": <agent name>}"
                        .into(),
                );
            }
        }
    }
    None
}

/// A UUID as serde writes one: 36 characters, lower-case hex in 8-4-4-4-12
fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_digit() || ('a'..='f').contains(&c),
        })
}

/// `OBL-YYYY-NNNN`, exactly
fn is_obl(s: &str) -> bool {
    s.len() == 13
        && s.starts_with("OBL-")
        && s[4..].char_indices().all(|(i, c)| match i {
            4 => c == '-',
            _ => c.is_ascii_digit(),
        })
}

/// `YYYY-MM-DDTHH:MM:SSZ`, exactly, as an instant
fn utc_seconds(s: &str) -> Option<chrono::NaiveDateTime> {
    let shaped = s.len() == 20
        && s.char_indices().all(|(i, c)| match i {
            4 | 7 => c == '-',
            10 => c == 'T',
            13 | 16 => c == ':',
            19 => c == 'Z',
            _ => c.is_ascii_digit(),
        });
    // No leap second: chrono reads `:60`, Python's datetime does not
    (shaped && &s[17..19] < "60")
        .then(|| {
            chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%SZ").ok()
        })
        .flatten()
}

#[cfg(test)]
pub(crate) mod tests;
