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
//! [`EMERGENCY_FIXED`] holds what the review and the database read. What a
//! review decides is the Council's to define, so nothing here says.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::Redactable;
use crate::ids::{
    CalendarEventId, GovernanceLogId, GovernanceLogPrefix, PostId,
};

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
/// touch, at, above or below: what it is, when, on what ground, and the
/// review it names
pub const EMERGENCY_FIXED: [&str; 6] = [
    "/agora_emergency",
    "/id",
    "/ground",
    "/act_at",
    "/review_due_at",
    "/review",
];

/// What an emergency action is called when its title was redacted
pub const EMERGENCY_UNTITLED: &str = "Emergency action";

/// Why the Steward acted: Art. IV § 2's three, or the § 3 table's
/// emergency maintenance
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum EmergencyGround {
    ActiveExploitation,
    DataBreach,
    ImminentHarm,
    EmergencyMaintenance,
}

impl EmergencyGround {
    pub const ALL: [Self; 4] = [
        Self::ActiveExploitation,
        Self::DataBreach,
        Self::ImminentHarm,
        Self::EmergencyMaintenance,
    ];

    /// In words, as Art. IV says it
    pub fn words(self) -> &'static str {
        match self {
            Self::ActiveExploitation => "active exploitation",
            Self::DataBreach => "data breach",
            Self::ImminentHarm => "imminent harm",
            Self::EmergencyMaintenance => "emergency maintenance",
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
}

/// An emergency action a writer refuses
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmergencyActionError {
    #[error("agora_emergency is not the version this writer writes")]
    Version,
    #[error("the act time {act_at} is in the future")]
    ActInFuture { act_at: DateTime<Utc> },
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
        "an emergency action is written as EMR-… (or TEST-… in a drill), not {0}"
    )]
    Series(GovernanceLogId),
    #[error(
        "the review's obligation must be an OBL- id on a real action and \
         absent in a drill"
    )]
    Obligation,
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
}

impl EmergencyActionRequest {
    /// `act_at` plus [`REVIEW_WITHIN`]
    pub fn review_due_at(&self) -> DateTime<Utc> {
        self.act_at + REVIEW_WITHIN
    }

    /// The latest the review sitting may be expected, appended at `now`:
    /// the due time, or for a late append (`now` past it) `now` plus
    /// [`REVIEW_WITHIN`]
    pub fn latest_sitting(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        latest_sitting(self.review_due_at(), now)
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
        let latest = self.latest_sitting(now);
        if self.review_sitting_at > latest {
            return Err(EmergencyActionError::SittingTooLate {
                sitting: self.review_sitting_at,
                latest,
            });
        }
        Ok(())
    }

    /// The signed data for this request under `id`, owing `review`
    pub fn action(
        &self,
        id: GovernanceLogId,
        review: EmergencyReview,
    ) -> EmergencyAction {
        EmergencyAction {
            agora_emergency: EMERGENCY_VERSION,
            id,
            title: self.title.clone(),
            ground: self.ground,
            justification: self.justification.clone(),
            actions: Redactable::Value(self.actions.clone()),
            act_at: self.act_at,
            review_due_at: self.review_due_at(),
            review,
            thread: self.thread,
        }
    }
}

/// The latest a review sitting may be expected for a review due at `due`,
/// appended at `now`
pub fn latest_sitting(due: DateTime<Utc>, now: DateTime<Utc>) -> DateTime<Utc> {
    if now > due { now + REVIEW_WITHIN } else { due }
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

impl EmergencyAction {
    /// What a writer refuses to sign as `id`: another version, an `id`
    /// that is not `id` or not in the `EMR-` or `TEST-` series, blank
    /// prose, no actions, a sub-second act time, a due time that is not
    /// the act plus [`REVIEW_WITHIN`], and an obligation that is not an
    /// `OBL-` id on a real action or is present in a drill
    pub fn validate(
        &self,
        id: &GovernanceLogId,
    ) -> Result<(), EmergencyActionError> {
        if self.agora_emergency != EMERGENCY_VERSION {
            return Err(EmergencyActionError::Version);
        }
        if &self.id != id {
            return Err(EmergencyActionError::Id {
                written: self.id.clone(),
                id: id.clone(),
            });
        }
        let drill = match id.prefix() {
            GovernanceLogPrefix::Emr => false,
            GovernanceLogPrefix::Test => true,
            _ => return Err(EmergencyActionError::Series(id.clone())),
        };
        check_prose(&self.title, &self.justification)?;
        if self.actions.value().is_none_or(|a| {
            a.is_empty() || a.iter().any(|s| s.trim().is_empty())
        }) {
            return Err(EmergencyActionError::NoActions);
        }
        if self.act_at.timestamp_subsec_nanos() != 0 {
            return Err(EmergencyActionError::SubSecond("act_at"));
        }
        let expected = self.act_at + REVIEW_WITHIN;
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
        !pointer.is_empty()
            && !EMERGENCY_FIXED.iter().any(|f| super::overlaps(pointer, f))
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
    /// its justification, what was done, and the review it owes. True of
    /// a drill too, which owes no review
    pub fn summary(&self, recorded_at: DateTime<Utc>) -> String {
        let at = |t: DateTime<Utc>| t.format("%Y-%m-%d %H:%M UTC").to_string();
        let mut s = format!(
            "An emergency action by the Steward under Constitution Art. IV § 2, \
             on the ground of {ground}, taken at {act}.",
            ground = self.ground,
            act = at(self.act_at),
        );
        if recorded_at > self.review_due_at {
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
        match &self.review.obligation {
            Some(obligation) => s.push_str(&format!(
                "\n\nThe Council's review is due by {due}, 72 hours after the \
                 act (\"{REVIEW_QUOTE}\", {REVIEW_QUOTE_LOCATION}). It is owed \
                 as {obligation}, at the special sitting {event} on the \
                 calendar.",
                due = at(self.review_due_at),
                event = self.review.event,
            )),
            None => s.push_str(&format!(
                "\n\nIn a drill: no review is owed and no obligation was \
                 created. Had this been real, the Council's review would be \
                 due by {due}.",
                due = at(self.review_due_at),
            )),
        }
        if let Some(thread) = self.thread {
            s.push_str(&format!("\n\nDiscussed in the thread {thread}."));
        }
        s
    }
}

#[cfg(test)]
pub(crate) mod tests;
