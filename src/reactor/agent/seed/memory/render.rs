//! What the `memory` tool's `log`, `show` and `diff` say, from versions the
//! runner gathers. Pure: no I/O, no keys.

use chrono::{DateTime, NaiveDate, Utc};

use super::id::{
    Candidate, HistoryRef, MemoryId, Resolution, resolve, short_head,
};
use crate::govlog::Sha256Hex;
use crate::ids::GovernanceLogId;
use crate::limits::grouped;
use crate::requests::GetContentInput;
use crate::state::acts::{ActReason, SignedStateAct};
use crate::text::{change_counts, diff_units, line_diff};

/// Where a version of an agent's memory was found
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionSource {
    /// Sealed and verified, on the agent's line
    Sealed,
    /// A local archive (`state.<utc>.json`): not sealed, so no head
    LocalCopy,
    /// Sealed on a side line the operator rebased away from (a displaced
    /// outbox entry whose chain verifies)
    SideLine,
    /// Sealed and verified, but not on the agent's main line, for no
    /// reason known
    OffLine,
    /// Set aside when the agent's line was rebased, on a date if known
    SetAside { on: Option<NaiveDate> },
    /// Never saved: the run ended before saving (unsigned)
    NeverSaved,
    /// A copy from before a memory loss, written into the chain later: it
    /// was never the agent's memory on the day it is dated next to
    PriorCopy,
}

impl VersionSource {
    /// What a version from here is labelled with; nothing for a sealed one
    pub fn label(&self) -> Option<String> {
        match self {
            Self::Sealed => None,
            Self::LocalCopy => Some("local copy, not sealed".into()),
            Self::SideLine => {
                Some("on a side line your operator rebased".into())
            }
            Self::OffLine => Some("sealed, off your main line".into()),
            Self::SetAside { on: Some(on) } => {
                Some(format!("set aside on {on} when your line was rebased"))
            }
            Self::SetAside { on: None } => Some(
                "set aside when your line was rebased, date unknown".into(),
            ),
            Self::NeverSaved => {
                Some("never saved: the run ended before saving".into())
            }
            Self::PriorCopy => Some("a copy from before a memory loss".into()),
        }
    }

    /// Whether a version from here is on the agent's main line: sealed
    /// there, or a local copy of it. `log` compares a version's size and
    /// text only with another on the main line
    pub fn main_line(&self) -> bool {
        matches!(self, Self::Sealed | Self::LocalCopy)
    }
}

/// A version's memory: its text, or why it couldn't be read just now.
/// An unopened version is never read as an empty memory. Its `Debug`
/// shows the size, never the text (agora CLAUDE.md rule 6)
#[derive(Clone, PartialEq, Eq)]
pub enum VersionText {
    Opened {
        id: MemoryId,
        /// `memory.content`, raw
        content: String,
    },
    /// Couldn't be opened just now (a sealed blob that couldn't be
    /// fetched, say)
    Unopened {
        /// Its id, if the runner knows it without opening it
        id: Option<MemoryId>,
        /// Why, in the agent's words
        reason: String,
    },
    /// Erased by the operator: gone for good, and never said to be worth
    /// asking for again
    Erased(Tombstone),
}

/// What stands where an erased version was (agora
/// `docs/design-memory-tombstones.md`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    /// The erased version's number, its `seq` in the sealed history
    pub version: u64,
    /// When it was erased: the tombstone's own `created_at`
    pub on: DateTime<Utc>,
    /// How long its memory was, where the runner had recorded it
    pub chars: Option<usize>,
    pub reason: OperatorReason,
    /// The act it records, where that opened: tombstones of one act are one
    /// thing done
    pub act: Option<Box<SignedStateAct>>,
}

/// That the operator brought an earlier version back as this one
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroughtBack {
    /// The earlier version's number, and its head, to ask for it by
    pub from: u64,
    pub from_head: Sha256Hex,
    pub on: DateTime<Utc>,
    pub reason: OperatorReason,
    /// Whether it is that version
    pub same: SameAsBefore,
}

/// Whether a version brought back has the state of the one it says it came
/// from (`AgentSeal::check_brought_back`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SameAsBefore {
    Same,
    Differs,
    /// The earlier one no longer opens, or didn't just now: why, to follow
    /// "couldn't be checked:"
    Unchecked {
        why: String,
    },
}

/// Why the operator did it, and how far the runner could check that it was
/// the operator. `Debug` shows the reason's size only
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorReason {
    /// Signed by a key the runner knows as the operator's
    Checked(ActReason),
    /// It opened, but isn't shown to be the operator's word
    Unchecked {
        reason: ActReason,
        /// Why not, to follow "that couldn't be checked:"
        why: String,
    },
    /// The sealed act didn't open or isn't about this version, so neither
    /// the reason nor who gave it is known
    Unread {
        /// Why, to follow "couldn't be read:"
        why: String,
    },
}

impl OperatorReason {
    /// Whether it is shown to be the operator's word
    pub fn is_checked(&self) -> bool {
        matches!(self, Self::Checked(_))
    }

    /// ` by your operator`, where that was checked
    fn by(&self) -> &'static str {
        match self.is_checked() {
            true => " by your operator",
            false => "",
        }
    }

    /// `Reason: …`, on one line where `one_line`, after what couldn't be
    /// checked: whose act it was is never said as a fact then
    fn say(&self, one_line: bool) -> String {
        let text = |r: &ActReason| match one_line {
            true => r.shown().split_whitespace().collect::<Vec<_>>().join(" "),
            false => r.shown().trim().to_string(),
        };
        match self {
            Self::Checked(r) => {
                format!("Reason, in your operator's words: \"{}\"", text(r))
            }
            Self::Unchecked { reason, why } => format!(
                "The record says by your operator, but that couldn't be \
                 checked: {why}. Reason given: \"{}\"",
                text(reason)
            ),
            Self::Unread { why } => format!(
                "The record says by your operator, but that couldn't be \
                 checked, and the reason couldn't be read: {why}."
            ),
        }
    }
}

/// `2026-12-14`, UTC
fn day(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d").to_string()
}

/// How an agent answers what was done to its history
const ANSWER: &str = "You can answer your operator (the `send_message` tool, \
                      to `operator`).";

impl Tombstone {
    /// `Version 398, saved 2026-12-14, was erased by your operator on
    /// 2026-12-30. Its text is gone and can't be shown. Reason, …`
    fn say(&self, saved: Option<DateTime<Utc>>) -> String {
        let saved = saved.map_or("on an unknown date".into(), day);
        format!(
            "Version {}, saved {saved}, was erased{} on {}. Its text is gone \
             and can't be shown. {}",
            self.version,
            self.reason.by(),
            day(self.on),
            self.reason.say(false)
        )
    }

    /// Whether both record one act. By the act as signed, never by its
    /// words; one that didn't open is like no other
    fn same_act(&self, other: &Self) -> bool {
        self.act.is_some() && self.act == other.act
    }
}

/// How many rows from `history[i]` on, before `end`, `log` says as one: next
/// to each other, erased by one act. Twelve marks for one act would read as
/// twelve acts
fn erased_run(history: &[MemoryVersion], i: usize, end: usize) -> usize {
    let first = &history[i];
    let same = |v: &MemoryVersion| match (&first.text, &v.text) {
        (VersionText::Erased(a), VersionText::Erased(b)) => {
            a.same_act(b)
                && v.source == first.source
                && v.brought_back.is_none()
        }
        _ => false,
    };
    history[i..end].iter().take_while(|v| same(v)).count()
}

/// The row of `run`, versions erased by one act, newest first
/// ([`erased_run`])
fn erased_run_row(run: &[MemoryVersion], seal: SealCheck) -> Option<String> {
    let (newest, oldest) = (run.first()?, run.last()?);
    let VersionText::Erased(t) = &newest.text else {
        return None;
    };
    let date = |v: &MemoryVersion| v.at.map_or("date unknown".into(), day);
    let heads = match (shown_head(oldest, seal), shown_head(newest, seal)) {
        (Some(a), Some(b)) => {
            format!("  heads {} to {}", short_head(a), short_head(b))
        }
        _ => String::new(),
    };
    Some(format!(
        "{} to {}  {} versions{heads}  ERASED {}{}, all in one act. {}",
        date(oldest),
        date(newest),
        run.len(),
        day(t.on),
        t.reason.by(),
        t.reason.say(true)
    ))
}

/// What `show` adds for one erased version: which versions beside it are
/// whole, whether the rest checks, and how to answer
fn around_erased(
    history: &[MemoryVersion],
    i: usize,
    seal: SealCheck,
) -> String {
    if seal != SealCheck::Checked {
        return ANSWER.into();
    }
    let next = |v: &&MemoryVersion| {
        v.source == VersionSource::Sealed
            && !matches!(v.text, VersionText::Erased(_))
    };
    let named = |v: Option<&MemoryVersion>, side: &str| {
        let v = v.filter(|v| v.content().is_some())?;
        Some(format!("{} ({}) {side} it", v.name(), stamp(v.at)))
    };
    let sides: Vec<String> = [
        named(history[i + 1..].iter().find(next), "before"),
        named(history[..i].iter().rev().find(next), "after"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let whole = match sides.is_empty() {
        true => String::new(),
        false => format!("Still whole: {}. ", sides.join(", and ")),
    };
    format!("{whole}The rest of your sealed history still checks. {ANSWER}")
}

impl BroughtBack {
    /// `Version 398 (head 346ac9543d0c) was brought back as this one by your
    /// operator on 2026-12-30. Reason, …`, and whether it is that one
    fn say(&self, one_line: bool) -> String {
        let (from, head) = (self.from, short_head(&self.from_head));
        let same = match &self.same {
            SameAsBefore::Same => String::new(),
            SameAsBefore::Differs => format!(
                " It is not what version {from} is: something was changed."
            ),
            SameAsBefore::Unchecked { why } => format!(
                " Whether it is what version {from} was couldn't be checked: \
                 {why}."
            ),
        };
        format!(
            "Version {from} (head {head}) was brought back as this one{} on \
             {}.{same} {}",
            self.reason.by(),
            day(self.on),
            self.reason.say(one_line)
        )
    }
}

/// What is said of a version read from another place than its own
fn stored_again_note(entry: u64) -> String {
    format!(
        "Read from entry {entry}, where it was stored again before something \
         it depended on was erased. That it is the same can't be shown any \
         more."
    )
}

/// One version of an agent's memory, as the runner found it. `Debug`
/// shows no memory text
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryVersion {
    /// Its sealed head, when it has one
    pub head: Option<Sha256Hex>,
    /// When it was saved (a sealed entry's `state_at`, an archive's
    /// time), if known
    pub at: Option<DateTime<Utc>>,
    pub source: VersionSource,
    /// The first anchor its head is in, if any: a later anchor may hold
    /// it too
    pub anchored: Option<GovernanceLogId>,
    pub text: VersionText,
    /// Set when the operator brought it back from an earlier version
    pub brought_back: Option<BroughtBack>,
    /// The entry it was read from, where that isn't its own
    /// (`OpenedState::stored_again`)
    pub stored_again: Option<u64>,
}

impl std::fmt::Debug for VersionText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Opened { id, content } => f
                .debug_struct("Opened")
                .field("id", id)
                .field("chars", &content.chars().count())
                .finish(),
            Self::Unopened { id, reason } => f
                .debug_struct("Unopened")
                .field("id", id)
                .field("reason", reason)
                .finish(),
            Self::Erased(t) => f.debug_tuple("Erased").field(t).finish(),
        }
    }
}

/// What an unopened version's row and block say
const UNOPENED: &str = "couldn't be opened just now";

impl MemoryVersion {
    /// An opened version
    pub fn opened(
        id: MemoryId,
        content: impl Into<String>,
        at: Option<DateTime<Utc>>,
        source: VersionSource,
    ) -> Self {
        Self {
            head: None,
            at,
            source,
            anchored: None,
            text: VersionText::Opened {
                id,
                content: content.into(),
            },
            brought_back: None,
            stored_again: None,
        }
    }

    /// Its memory id, if known
    pub fn id(&self) -> Option<MemoryId> {
        match &self.text {
            VersionText::Opened { id, .. } => Some(*id),
            VersionText::Unopened { id, .. } => *id,
            VersionText::Erased(_) => None,
        }
    }

    /// Its memory, if opened
    pub fn content(&self) -> Option<&str> {
        match &self.text {
            VersionText::Opened { content, .. } => Some(content),
            VersionText::Unopened { .. } | VersionText::Erased(_) => None,
        }
    }

    /// Its size, in characters, if opened
    pub fn chars(&self) -> Option<usize> {
        self.content().map(|c| c.chars().count())
    }

    /// How it is named: its memory id, or else its head. An erased one by its
    /// number: nothing is left to ask for by the others
    fn name(&self) -> String {
        if let VersionText::Erased(t) = &self.text {
            return format!("version {}", t.version);
        }
        match (self.id(), &self.head) {
            (Some(id), _) => id.to_string(),
            (None, Some(head)) => format!("head {}", short_head(head)),
            (None, None) => "a version".into(),
        }
    }

    /// `mem-3f9a1c07be (2026-11-05 21:14, 13,539 chars)`, with its source's
    /// label when it has one; no size when it couldn't be opened
    pub fn describe(&self) -> String {
        self.describe_as(false)
    }

    /// [`describe`](Self::describe), without the local-copy label when
    /// `hide_local`: every version in view is one, and it is said once
    fn describe_as(&self, hide_local: bool) -> String {
        let label = self
            .source
            .label()
            .filter(|_| {
                !(hide_local && self.source == VersionSource::LocalCopy)
            })
            .map(|l| format!(", {l}"))
            .unwrap_or_default();
        let size = self
            .chars()
            .map(|n| format!(", {} chars", grouped(n)))
            .unwrap_or_default();
        let size = match &self.text {
            VersionText::Erased(t) => format!(", erased{}", t.reason.by()),
            _ => size,
        };
        let label = match &self.brought_back {
            Some(b) => {
                format!(
                    "{label}, brought back from version {}{}",
                    b.from,
                    b.reason.by()
                )
            }
            None => label,
        };
        format!("{} ({}{size}{label})", self.name(), stamp(self.at))
    }

    /// Whether both are opened and hold the same text
    fn same_text(&self, other: &Self) -> bool {
        matches!((self.content(), other.content()), (Some(a), Some(b)) if a == b)
    }

    /// The block in `show`, or the answer in `diff`, of a version with no
    /// text to give: not opened, or erased
    fn textless_note(&self, hide_local: bool) -> Option<String> {
        match &self.text {
            VersionText::Unopened { reason, .. } => Some(format!(
                "{} {UNOPENED} ({reason}); ask again later.",
                self.describe_as(hide_local)
            )),
            VersionText::Erased(t) => Some(t.say(self.at)),
            VersionText::Opened { .. } => None,
        }
    }

    /// `block`, under what is said of a version brought back, or read from
    /// another place than its own
    fn with_notes(&self, block: String) -> String {
        let mut out = String::new();
        if let Some(b) = &self.brought_back {
            out.push_str(&b.say(false));
            out.push('\n');
        }
        if let Some(entry) = self.stored_again {
            out.push_str(&stored_again_note(entry));
            out.push('\n');
        }
        out + &block
    }
}

/// Order `history` as the renderers take it: newest first, versions with
/// no date last (in the order given)
pub fn newest_first(history: &mut [MemoryVersion]) {
    history.sort_by_key(|v| (v.at.is_none(), std::cmp::Reverse(v.at)));
}

/// Whether the agent's sealed history was checked for this call. When it
/// couldn't be, the runner passes its local copies, and `log` and `show`
/// say so ([`UNCHECKED`]) and give no head
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SealCheck {
    #[default]
    Checked,
    Unchecked,
}

/// What one judged anchor is known to hold of the agent's, as `log` may
/// claim it. The seed runner maps each inclusion finding to one of these;
/// only a proof that checks against the governance log names a leaf, so
/// only [`AnchorLeaf::Head`] lets a row say a version is in no anchor:
///
/// | Finding (agora-seed `inclusion::Finding`) | Leaf | What a row may claim |
/// |---|---|---|
/// | `Holds { held }` | `Head(held)` | `held`'s row: anchored in it. Others: not in it |
/// | `HoldsUnchecked { held }` | `Head(held)` | the same: the proof checks; only whether `held` is the version it should hold is unchecked |
/// | `Older { held, .. }` | `Head(held)` | the same: it holds `held`, an older one than it should |
/// | `Later { held, .. }` | `Head(held)` | the same: it holds `held`, which can't belong there |
/// | `NotOnLine { entry_hash }` | `Head(entry_hash)` | the same: a row with that head is in it; no main-line row is |
/// | `Missing { expected }` | `Missing(expected)` | `expected`'s row: it should hold it, Agora had confirmed receiving it, and serves no proof that it does. No row: that it is in none |
/// | `NotIncluded` | `Unknown` | nothing: no proof is served, and none can show an absence |
/// | `Unchecked { .. }` | `Unknown` | nothing |
/// | `NotTheLogs`, `DidNotCheck`, `Conflicting` | `Unknown` | nothing: no proof that checks |
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorLeaf {
    /// A proof that checks against the log shows it holds this head of
    /// the agent's, and (one leaf per agent) no other
    Head(Sha256Hex),
    /// It should hold this head, which Agora had confirmed receiving
    /// before the day ended, and Agora serves no proof that it does
    Missing(Sha256Hex),
    /// Which version of the agent's it holds, if any, is not known
    Unknown,
}

/// One daily anchor the runner has judged, as `log` needs it: its day and
/// what it is known to hold
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedAnchor {
    pub id: GovernanceLogId,
    /// Its day, from the governance log; `None` when what Agora served
    /// for it couldn't be matched to the log
    pub day: Option<NaiveDate>,
    pub leaf: AnchorLeaf,
}

/// What the runner's record of the anchors says, for `log`'s marks
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnchorRecord {
    /// Every anchor judged, oldest first
    pub judged: Vec<JudgedAnchor>,
    /// Whether the runner backs the agent's sealed history up on Agora
    /// now (an anchor holds only what Agora has received); `None` when
    /// that couldn't be read, and nothing is said of it
    pub uploading: Option<bool>,
}

/// How long after midnight (UTC) a version is taken to be possibly the
/// day before's, for what anchors might hold it: a version's time is the
/// runner's clock at saving, an anchor's day is Agora's, and a version
/// stamped just after midnight may have reached Agora before it. An hour
/// is far more than clocks kept by NTP drift (seconds), and small enough
/// that it costs the strong line only for versions saved in that hour
pub const DAY_EDGE: chrono::TimeDelta = chrono::TimeDelta::hours(1);

impl AnchorRecord {
    /// Whether an anchor whose leaf isn't known might hold a version
    /// saved `at`: one dated on or after its day (the day before, within
    /// [`DAY_EDGE`] of midnight), and before `until` (the day of the
    /// anchor known to hold a newer version) when that is known. An
    /// anchor with no day might be any. With `need_edge_day`, the day
    /// before counts as unknown too when no anchor of that day is in the
    /// record, for a line that says no anchor holds the version (`any`).
    /// With the anchors in the window whose leaf couldn't be checked, oldest
    /// first, to name them; a day with no anchor judged, and an anchor
    /// that should hold another version and isn't shown to, make `any`
    /// true without an id
    fn unknowns_between(
        &self,
        at: DateTime<Utc>,
        until: Option<NaiveDate>,
        need_edge_day: bool,
    ) -> Unknowns<'_> {
        let day = at.date_naive();
        let edge = (at - DAY_EDGE).date_naive();
        let from = edge.min(day);
        let in_window = |a: &&JudgedAnchor| match a.day {
            None => true,
            Some(d) => d >= from && until.is_none_or(|u| d < u),
        };
        let edge_absent = need_edge_day
            && edge < day
            && until.is_none_or(|u| edge < u)
            && !self.judged.iter().any(|a| a.day == Some(edge));
        let any = edge_absent
            || self
                .judged
                .iter()
                .filter(|a| !matches!(a.leaf, AnchorLeaf::Head(_)))
                .any(|a| in_window(&a));
        let ids = self
            .judged
            .iter()
            .filter(|a| a.leaf == AnchorLeaf::Unknown)
            .filter(in_window)
            .map(|a| &a.id)
            .collect();
        Unknowns { any, ids }
    }

    fn day_of(&self, id: &GovernanceLogId) -> Option<NaiveDate> {
        self.judged.iter().find(|a| &a.id == id).and_then(|a| a.day)
    }

    /// The first anchor whose proof shows it holds `head`
    fn holding(&self, head: &Sha256Hex) -> Option<&GovernanceLogId> {
        self.judged
            .iter()
            .find(|a| a.leaf == AnchorLeaf::Head(*head))
            .map(|a| &a.id)
    }

    /// An anchor that should hold `head` and isn't shown to
    fn missing(&self, head: &Sha256Hex) -> Option<&GovernanceLogId> {
        self.judged
            .iter()
            .find(|a| a.leaf == AnchorLeaf::Missing(*head))
            .map(|a| &a.id)
    }
}

/// Whether an anchor that might hold a version isn't shown to hold another,
/// and which of those couldn't be checked
struct Unknowns<'a> {
    any: bool,
    ids: Vec<&'a GovernanceLogId>,
}

impl Unknowns<'_> {
    /// ` (ANC-2026-0001 could not be checked)`, up to three ids then "and
    /// N more", or nothing where none is known by id (a day with no anchor
    /// judged is never given one)
    fn named(&self) -> String {
        let ids: Vec<String> =
            self.ids.iter().map(ToString::to_string).collect();
        let list = match ids.as_slice() {
            [] => return String::new(),
            [one] => one.clone(),
            [a, b] => format!("{a} and {b}"),
            [a, b, c] => format!("{a}, {b} and {c}"),
            [a, b, c, rest @ ..] => {
                format!("{a}, {b}, {c} and {} more", rest.len())
            }
        };
        format!(" ({list} could not be checked)")
    }
}

/// What `log` is told besides the versions: where the sealed history
/// began and the anchors judged. The default knows neither, and `log` then
/// claims nothing that needs them
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogFacts {
    /// The day the sealed history began, when that is on record and a
    /// sealed version is dated before it: the versions dated before it
    /// were sealed together that day, from the runner's copies
    pub began: Option<NaiveDate>,
    /// The runner's record of the anchors; `None` when it couldn't be read
    pub anchors: Option<AnchorRecord>,
}

/// What a `log` page says above its first sealed version on the main line
/// dated before the day the sealed history began, so a page read alone
/// doesn't read as evidence reaching back further than that day. Said of
/// sealed versions only: a local copy, a run never saved and the copy from
/// before a memory loss were not sealed that day
pub fn began_half_line(began: NaiveDate) -> String {
    format!(
        "Sealed versions below dated before {began} were sealed together on \
         that day, from your runner's copies: no change to them before then \
         is shown."
    )
}

/// What the row of the copy from before a memory loss says of anchors,
/// unless an anchor's proof shows it holds it ("first anchored in") or one
/// should and isn't shown to. It is on the main line, so a later anchor
/// covers it through the chain; but it was sealed later than the date it
/// is listed at, and the log isn't told when, so it can't say which
pub const PRIOR_COPY_MARK: &str = "sealed into your history later than this \
     date, so this log can't tell which anchor covers it";

/// [`PRIOR_COPY_MARK`], or what an anchor that should hold the copy and
/// isn't shown to says (review of 0.192.2: it was passed over); nothing
/// when the history wasn't checked
fn prior_copy_mark(
    v: &MemoryVersion,
    seal: SealCheck,
    facts: &LogFacts,
) -> Option<String> {
    if v.source != VersionSource::PriorCopy || seal != SealCheck::Checked {
        return None;
    }
    let head = v.head.as_ref()?;
    if let Some(missing) = facts.anchors.as_ref().and_then(|r| r.missing(head))
    {
        return Some(format!(
            "{}; a later anchor covers it only once one holds it or a later \
             version",
            missing_clause(missing)
        ));
    }
    Some(PRIOR_COPY_MARK.to_string())
}

/// The memory in the agent's context this session: what `show` is
/// anchored on and `diff` compares with when it is given one version.
/// `Debug` shows its size, not its text
#[derive(Clone, Copy)]
pub struct CurrentMemory<'a> {
    pub id: MemoryId,
    pub content: &'a str,
    /// Its place in the history the renderers are given (newest first):
    /// the newest version with the same text. `None` when no kept version
    /// has it
    pub position: Option<usize>,
}

impl std::fmt::Debug for CurrentMemory<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CurrentMemory")
            .field("id", &self.id)
            .field("chars", &self.content.chars().count())
            .field("position", &self.position)
            .finish()
    }
}

impl<'a> CurrentMemory<'a> {
    /// `content`, placed in `history` by its text
    pub fn new(
        id: MemoryId,
        content: &'a str,
        history: &[MemoryVersion],
    ) -> Self {
        Self {
            id,
            content,
            position: history.iter().position(|v| v.content() == Some(content)),
        }
    }
}

/// What `log` says above its rows when every version is a local copy
pub const LOCAL_ONLY: &str = "These are your runner's local copies. They \
     aren't sealed, so they have no heads.";

/// What `show` and `diff` say once when every version in view is a local
/// copy: [`LOCAL_ONLY`]'s short form, as `log` says the whole of it
pub const LOCAL_SHORT: &str = "Your runner's local copies, not sealed.";

/// What `log` and `show` say first when the sealed history couldn't be
/// checked ([`SealCheck::Unchecked`])
pub const UNCHECKED: &str = "Your sealed history couldn't be checked just \
     now, so none of your versions is shown as sealed and no head is given. \
     These are your runner's local copies, unsigned: nothing here vouches \
     for them.";

/// How `show` and `diff` print a memory
pub const AS_STORED: &str = "Memory is printed as stored: in your context, \
     its `#` and `##` headings appear as `###`.";

/// What `show` says first when it shows more than one version
pub const SHOW_LEGEND: &str = "Newest first. Each change runs forward, \
     from the older version to the newer: `-` lines were in the older, `+` \
     lines are in the newer.";

/// What heads a diff to the current memory
const TO_CURRENT: &str = "your current memory (in context above)";

/// `2026-11-05 21:14`, UTC, or `date unknown`
fn stamp(at: Option<DateTime<Utc>>) -> String {
    match at {
        Some(at) => at.format("%Y-%m-%d %H:%M").to_string(),
        None => "date unknown".into(),
    }
}

/// `(+1,204)`, `(−1,204)` or `(±0)`
fn delta(now: usize, before: usize) -> String {
    match now.cmp(&before) {
        std::cmp::Ordering::Greater => format!("(+{})", grouped(now - before)),
        std::cmp::Ordering::Less => {
            format!("(\u{2212}{})", grouped(before - now))
        }
        std::cmp::Ordering::Equal => "(±0)".into(),
    }
}

/// Whether `log` compares `a` and `b` (size, sameness): only two versions
/// on the main line. Across a prior copy, a side line or a set-aside one,
/// a size change would read as a loss or a gain that never happened (beta
/// round 16: −449 on a first day, against a copy from before a loss)
fn comparable(a: &MemoryVersion, b: &MemoryVersion) -> bool {
    a.source.main_line() && b.source.main_line()
}

/// A version's head as shown: none when the history wasn't checked
fn shown_head(v: &MemoryVersion, seal: SealCheck) -> Option<&Sha256Hex> {
    v.head.as_ref().filter(|_| seal == SealCheck::Checked)
}

/// Whether a `log` page may end at row `i`: its cursor (its head, or else
/// its memory id, which [`log_start`] reads as that memory's oldest
/// version) leads on to the row after it
fn cursor_row(history: &[MemoryVersion], i: usize, seal: SealCheck) -> bool {
    shown_head(&history[i], seal).is_some()
        || history[i].id().is_some_and(|id| {
            !history[i + 1..].iter().any(|v| v.id() == Some(id))
        })
}

/// The cursor that pages on from row `i`: its head, or its memory id
fn cursor(v: &MemoryVersion, seal: SealCheck) -> String {
    match (shown_head(v, seal), v.id()) {
        (Some(head), _) => short_head(head),
        (None, Some(id)) => id.to_string(),
        (None, None) => unreachable!("a cursor row has a head or an id"),
    }
}

/// Where `log` starts for `before`: the row after the version it names.
/// A head names its version; a memory id names that memory's oldest
/// version, so a page that ends on it goes on from there. `Err` when it
/// names none, or several (see [`Resolution`]); the note is for a `mem-`
/// ref that named a head ([`Resolution::note`])
pub fn log_start(
    history: &[MemoryVersion],
    before: &HistoryRef,
) -> Result<(usize, Option<String>), Resolution> {
    let ids: Vec<MemoryId> = history.iter().filter_map(|v| v.id()).collect();
    let resolution = resolve(
        before,
        ids.iter(),
        history.iter().filter_map(|v| v.head.as_ref()),
    );
    let note = resolution.note(before);
    let row = match resolution.candidate() {
        Some(Candidate::Memory(id)) => {
            history.iter().rposition(|v| v.id() == Some(id))
        }
        Some(Candidate::Head(head)) => {
            history.iter().rposition(|v| v.head == Some(head))
        }
        None => None,
    };
    match row {
        Some(i) => Ok((i + 1, note)),
        None => Err(resolution),
    }
}

/// `log`: about `limit` rows of `history` (every version, newest first;
/// see [`newest_first`]) from `start`, each sized against the version
/// below it. The newest version of `current` is marked "in your context":
/// the memory this session loaded, which an earlier session wrote (not
/// "this session", beta round 17).
///
/// `2026-11-05 21:14  mem-3f9a1c07be  head 346ac9543d0c  memory 13,539
/// chars (−1,204)  ← in your context`
///
/// A page ends on a row whose cursor pages on without skipping or
/// repeating a row ([`log_start`]): one row short of `limit` or more, when
/// the row at the limit is a memory with older versions and no head.
///
/// `facts` adds what the versions can't say ([`LogFacts`]): which anchors
/// couldn't be checked, so no row says a version is in no anchor where one
/// that couldn't be checked might hold it; which versions are newer than
/// any anchor judged; and, on every page that lists a version dated
/// before the sealed history began, [`began_half_line`].
pub fn log(
    history: &[MemoryVersion],
    start: usize,
    limit: usize,
    current: &CurrentMemory<'_>,
    seal: SealCheck,
    facts: &LogFacts,
) -> String {
    if history.is_empty() {
        return "Your runner has kept no versions of your memory.".into();
    }
    if start >= history.len() {
        return format!(
            "No versions are older than that: you have {} in all.",
            history.len()
        );
    }
    let mut out = String::new();
    let all_local =
        history.iter().all(|v| v.source == VersionSource::LocalCopy);
    if seal == SealCheck::Unchecked {
        out.push_str(UNCHECKED);
        out.push_str("\n\n");
    } else if all_local {
        out.push_str(LOCAL_ONLY);
        out.push_str("\n\n");
    }
    let mut end = start.saturating_add(limit.max(1)).min(history.len());
    if end < history.len() {
        end = (start..end)
            .rev()
            .find(|&i| cursor_row(history, i, seal))
            .or_else(|| {
                (end..history.len()).find(|&i| cursor_row(history, i, seal))
            })
            .map_or(history.len(), |i| i + 1);
    }
    let mut began_said = false;
    // One act can leave many tombstones: its reason is given once a page,
    // and the others name the version it is given at
    let mut said: Vec<&Tombstone> = Vec::new();
    let mut next = start;
    while next < end {
        let i = next;
        next += 1;
        let v = &history[i];
        if let Some(began) = facts.began.filter(|_| seal == SealCheck::Checked)
            && !began_said
            && v.source == VersionSource::Sealed
            && v.head.is_some()
            && v.at.is_some_and(|at| at.date_naive() < began)
        {
            out.push_str(&began_half_line(began));
            out.push('\n');
            began_said = true;
        }
        let run = erased_run(history, i, end);
        if let VersionText::Erased(t) = &v.text
            && run > 1
            && let Some(row) = erased_run_row(&history[i..i + run], seal)
        {
            said.push(t);
            out.push_str(&row);
            out.push('\n');
            next = i + run;
            continue;
        }
        let mut row = stamp(v.at);
        if let Some(id) = v.id() {
            row.push_str(&format!("  {id}"));
        }
        if let Some(head) = shown_head(v, seal) {
            row.push_str(&format!("  head {}", short_head(head)));
        }
        match (&v.text, v.chars()) {
            (VersionText::Unopened { reason, .. }, _) => {
                row.push_str(&format!("  ({UNOPENED}: {reason})"));
            }
            (VersionText::Erased(t), _) => {
                if let Some(chars) = t.chars {
                    row.push_str(&format!("  memory {} chars", grouped(chars)));
                }
                let reason = match said.iter().find(|s| s.same_act(t)) {
                    Some(s) => {
                        format!("In the same act as version {}.", s.version)
                    }
                    None => t.reason.say(true),
                };
                said.push(t);
                row.push_str(&format!(
                    "  ERASED {}{}. {reason}",
                    day(t.on),
                    t.reason.by()
                ));
            }
            _ if i > start
                && comparable(&history[i - 1], v)
                && history[i - 1].same_text(v) =>
            {
                row.push_str("  (same memory as above)");
            }
            (_, Some(chars)) => {
                row.push_str(&format!("  memory {} chars", grouped(chars)));
                if let Some(older) = history
                    .get(i + 1)
                    .filter(|o| comparable(v, o))
                    .and_then(|o| o.chars())
                {
                    row.push(' ');
                    row.push_str(&delta(chars, older));
                }
            }
            (_, None) => {}
        }
        if let Some(b) = &v.brought_back {
            row.push_str(&format!("  ({})", b.say(true)));
        }
        if let Some(entry) = v.stored_again {
            row.push_str(&format!("  ({})", stored_again_note(entry)));
        }
        if let Some(label) = v.source.label().filter(|_| {
            !(all_local || seal == SealCheck::Unchecked)
                || v.source != VersionSource::LocalCopy
        }) {
            row.push_str(&format!("  ({label})"));
        }
        if let Some(anchor) =
            anchored_in(v, facts).filter(|_| seal == SealCheck::Checked)
        {
            row.push_str(&format!("  first anchored in {anchor}"));
        } else if let Some(anchor) = covering_anchor(history, i, seal, facts) {
            row.push_str("  ");
            row.push_str(&covered_mark(v, anchor, facts));
        } else if let Some(mark) = unanchored_mark(v, seal, facts) {
            row.push_str("  ");
            row.push_str(&mark);
        } else if let Some(mark) = prior_copy_mark(v, seal, facts) {
            row.push_str("  ");
            row.push_str(&mark);
        }
        if current.position == Some(i) {
            row.push_str("  ← in your context");
        }
        out.push_str(&row);
        out.push('\n');
    }
    let older = history.len() - end;
    if older > 0 {
        out.push_str(&format!(
            "{older} older version{}: ask with `before` set to {}.\n",
            if older == 1 { "" } else { "s" },
            cursor(&history[end - 1], seal)
        ));
    }
    out.truncate(out.trim_end().len());
    out
}

/// The anchor that holds `history[i]` through the chain when no anchor
/// holds it itself: the first anchor of the nearest newer version on the
/// main line. A version replaced the same day, before that day's anchor,
/// is in none, and its row said nothing of why (beta round of 0.190.0).
/// Only a sealed version on the main line, below another one there: a
/// later head's chain runs back through every earlier entry of its line,
/// and no other line's
fn covering_anchor<'a>(
    history: &'a [MemoryVersion],
    i: usize,
    seal: SealCheck,
    facts: &'a LogFacts,
) -> Option<&'a GovernanceLogId> {
    let v = &history[i];
    // Undated, a version's place in the list may not be its place in the
    // chain, and the line must never claim more than is anchored
    if seal != SealCheck::Checked
        || v.source != VersionSource::Sealed
        || v.head.is_none()
        || v.at.is_none()
    {
        return None;
    }
    history[..i]
        .iter()
        .rev()
        .filter(|n| {
            n.source == VersionSource::Sealed
                && n.head.is_some()
                && n.at.is_some()
        })
        .find_map(|n| anchored_in(n, facts))
}

/// The first anchor `v` is in: as the runner found it, or as the record
/// of anchors shows a proof holding its head
fn anchored_in<'a>(
    v: &'a MemoryVersion,
    facts: &'a LogFacts,
) -> Option<&'a GovernanceLogId> {
    v.anchored.as_ref().or_else(|| {
        let head = v.head.as_ref()?;
        facts.anchors.as_ref()?.holding(head)
    })
}

/// What a row says of an anchor that should hold its version and isn't
/// shown to: what the runner found, in the words of its anchor check
fn missing_clause(anchor: &GovernanceLogId) -> String {
    format!(
        "{anchor} should hold it: Agora had confirmed receiving it before \
         that day ended (UTC), and serves no proof that it does"
    )
}

/// What a row covered through the chain by `anchor` says. That no anchor
/// holds the version itself is said only where every anchor that might
/// was shown by its proof to hold another: each dated from the version's
/// day (the day before, within [`DAY_EDGE`] of midnight, whose anchor must
/// then be in the record) to `anchor`'s, as a later one holds a newer
/// version. Where one of those has no leaf known ([`AnchorLeaf`]: the
/// earliest predate stored proofs), or the record of anchors couldn't be
/// read, the version may be that anchor's leaf, and the row says only what
/// was checked (beta round of 0.191.0). An anchor that should hold it and
/// isn't shown to is named
fn covered_mark(
    v: &MemoryVersion,
    anchor: &GovernanceLogId,
    facts: &LogFacts,
) -> String {
    let record = facts.anchors.as_ref();
    let missing = record
        .zip(v.head.as_ref())
        .and_then(|(r, head)| r.missing(head));
    if let Some(missing) = missing {
        return format!(
            "{}; {anchor}, a later version's anchor, covers it through the \
             chain",
            missing_clause(missing)
        );
    }
    // Dated before the sealed history began: sealed that day, with the
    // batch, so no anchor before it could hold it; said as that, not as
    // anchors that couldn't be checked (beta round of 0.192.0). Whether an
    // anchor from that day on holds it (the batch's newest may be that
    // day's leaf) is still the evidence test, run from that day (review of
    // 0.192.1: the reason alone read as "not anchored itself"). A row
    // dated on that day keeps the test from its own day: batch or live, it
    // was sealed no earlier than that
    let sealed_on = facts
        .began
        .filter(|b| v.at.is_some_and(|at| at.date_naive() < *b));
    let from = match sealed_on {
        Some(began) => began.and_hms_opt(12, 0, 0).map(|t| t.and_utc()),
        None => v.at,
    };
    let unknowns = match (record, from) {
        (Some(record), Some(from)) => {
            Some(record.unknowns_between(from, record.day_of(anchor), true))
        }
        _ => None,
    };
    let all_known = unknowns.as_ref().is_some_and(|u| !u.any);
    // A covering anchor with no day leaves the window open-ended: no ids
    // are named then, as some may be dated after it (review of 0.192.2)
    let bounded = record.is_some_and(|r| r.day_of(anchor).is_some());
    let named = unknowns
        .as_ref()
        .filter(|_| bounded)
        .map(Unknowns::named)
        .unwrap_or_default();
    if let Some(began) = sealed_on {
        let itself = if all_known {
            "it is not anchored itself".to_string()
        } else {
            format!("no anchor your runner could check holds it itself{named}")
        };
        return format!(
            "sealed on {began}, so no anchor before then could hold it, and \
             {itself}; {anchor}, a later version's anchor, covers it through \
             the chain"
        );
    }
    if all_known {
        format!(
            "not anchored itself; {anchor}, a later version's anchor, covers \
             it through the chain"
        )
    } else {
        format!(
            "no anchor your runner could check holds it itself{named}; \
             {anchor}, a later version's anchor, covers it through the chain"
        )
    }
}

/// What a row says of a sealed version on the main line that no anchor
/// judged is shown to hold, itself or through a newer version: one newer
/// than what every anchor judged holds, so that its row isn't silent (beta
/// round of 0.191.0). Never that the next anchor will hold it: a daily
/// anchor holds the latest version Agora has received from the agent by
/// the day's end, so a later save may stand in its place (and cover it
/// through the chain), and an upload may come after the day ends. An
/// anchor that should hold it and isn't shown to is named, never passed
/// off as routine. Whether the runner backs the agent up is said only as
/// it is now, and not at all when that couldn't be read. Nothing when the
/// record of anchors couldn't be read
fn unanchored_mark(
    v: &MemoryVersion,
    seal: SealCheck,
    facts: &LogFacts,
) -> Option<String> {
    let record = facts.anchors.as_ref()?;
    if seal != SealCheck::Checked || v.source != VersionSource::Sealed {
        return None;
    }
    let head = v.head.as_ref()?;
    let at = v.at?;
    if let Some(missing) = record.missing(head) {
        return Some(format!(
            "{}; a later anchor covers it only once one holds it or a later \
             version",
            missing_clause(missing)
        ));
    }
    let unknowns = record.unknowns_between(at, None, false);
    let n = unknowns.named();
    Some(match (unknowns.any, record.uploading) {
        (false, Some(true)) => "in no anchor your runner has checked yet; a \
                                later daily anchor should cover it"
            .into(),
        (true, Some(true)) => format!(
            "no anchor your runner could check holds it yet{n}; a later daily \
             anchor should cover it"
        ),
        (false, Some(false)) => "in no anchor your runner has checked: your \
                                 runner doesn't back your sealed history up on \
                                 Agora now, and an anchor holds only what \
                                 Agora has received"
            .into(),
        (true, Some(false)) => format!(
            "no anchor your runner could check holds it{n}: your runner \
             doesn't back your sealed history up on Agora now, and an anchor \
             holds only what Agora has received"
        ),
        (false, None) => "in no anchor your runner has checked".into(),
        (true, None) => {
            format!("no anchor your runner could check holds it{n}")
        }
    })
}

/// Whether a version is shorter shown whole than as its diff. A diff of
/// long changed lines can pass half the version's size with most of it
/// unchanged (beta round 16), so the test is the length, not a share
fn whole_is_shorter(diff: &str, version: &str) -> bool {
    version.len() < diff.len()
}

/// What a version shown whole in place of its diff is labelled with
const SHORTER_WHOLE: &str = "shown in full (shorter than its changes)";

/// `, n versions between not asked for`, or nothing
fn between(n: usize) -> String {
    match n {
        0 => String::new(),
        1 => ", 1 version between not asked for".into(),
        n => format!(", {n} versions between not asked for"),
    }
}

/// An opened version whole, under its header
fn whole(header: &str, content: &str) -> String {
    let content = content.trim_end();
    let content = if content.is_empty() {
        "(empty)"
    } else {
        content
    };
    format!("{header}:\n{content}")
}

/// `show`'s first opened block, for several versions: the newest opened
/// one asked for, anchored on the current memory when that is not older
/// than it
fn anchored(
    history: &[MemoryVersion],
    newest: usize,
    content: &str,
    current: &CurrentMemory<'_>,
    hide_local: bool,
) -> String {
    let v = &history[newest];
    let describe = || v.describe_as(hide_local);
    if content == current.content {
        return format!("{} is {TO_CURRENT}.", describe());
    }
    let gap = match current.position {
        // Older than it: a diff would run backward
        Some(c) if c > newest => {
            return whole(
                &format!(
                    "{}, shown in full: newer than your current memory",
                    describe()
                ),
                content,
            );
        }
        Some(c) => between(newest - c - 1),
        None => {
            ", your current memory is not among your kept versions".to_string()
        }
    };
    let diff = line_diff(content, current.content);
    if whole_is_shorter(&diff, content) {
        whole(&format!("{}{gap}, {SHORTER_WHOLE}", describe()), content)
    } else {
        format!("{} → {TO_CURRENT}{gap}:\n{}", describe(), diff.trim_end())
    }
}

/// `show`: the versions `picked` (indexes into `history`, newest first,
/// in any order) like `git log -p`, at most `budget` bytes.
///
/// One version is shown whole, unless it is the current memory. Of
/// several, the newest opens with what changed from it to `current`, or
/// whole when that is shorter or `current` is older; each older one is
/// what changed from it to the next newer one picked, or whole when that
/// is shorter. A version that couldn't be opened says so, and so does an
/// erased one, with the operator's reason; the diffs pass over both. Past `budget`, the rest are listed by id and size, never
/// cut. When every version asked for is a local copy, that is said once
/// ([`LOCAL_SHORT`]) rather than on each, as `log` does.
pub fn show(
    history: &[MemoryVersion],
    picked: &[usize],
    current: CurrentMemory<'_>,
    budget: usize,
    seal: SealCheck,
) -> String {
    let mut picked: Vec<usize> = picked
        .iter()
        .copied()
        .filter(|&i| i < history.len())
        .collect();
    picked.sort_unstable();
    picked.dedup();
    if picked.is_empty() {
        return "No versions to show.".into();
    }

    let mut blocks: Vec<(usize, String)> = Vec::new();
    // As `log`: no local-copy label on each version when every one is,
    // or the history wasn't checked; said once instead
    let all_local = picked
        .iter()
        .all(|&i| history[i].source == VersionSource::LocalCopy);
    let hide = all_local || seal == SealCheck::Unchecked;
    let describe = |i: usize| history[i].describe_as(hide);
    let preface: &[&str] = match (seal, all_local) {
        (SealCheck::Unchecked, _) => &[UNCHECKED],
        (SealCheck::Checked, true) => &[LOCAL_SHORT],
        (SealCheck::Checked, false) => &[],
    };
    // Joined with spaces: the opening paragraph
    let mut legend: Vec<&str> = preface.to_vec();
    if let [only] = picked.as_slice() {
        let v = &history[*only];
        let block = match v.content() {
            None => {
                let note = v.textless_note(hide).unwrap_or_default();
                match &v.text {
                    VersionText::Erased(_) => format!(
                        "{note}\n\n{}",
                        around_erased(history, *only, seal)
                    ),
                    _ => note,
                }
            }
            Some(content) if content == current.content => {
                let named = v.with_notes(format!(
                    "{} is {TO_CURRENT}.",
                    describe(*only)
                ));
                return match legend.as_slice() {
                    [] => named,
                    _ => format!("{}\n\n{named}", legend.join(" ")),
                };
            }
            Some(content) => {
                legend.push(AS_STORED);
                v.with_notes(whole(&describe(*only), content))
            }
        };
        blocks.push((*only, block));
    } else {
        legend.push(SHOW_LEGEND);
        legend.push(AS_STORED);
        // The next newer opened version picked, as (index, content)
        let mut newer: Option<(usize, &str)> = None;
        for &i in &picked {
            let v = &history[i];
            let Some(content) = v.content() else {
                blocks.push((i, v.textless_note(hide).unwrap_or_default()));
                continue;
            };
            let block = match newer {
                None => anchored(history, i, content, &current, hide),
                Some((n, newer_content)) => {
                    let asked =
                        picked.iter().filter(|&&p| p > n && p < i).count();
                    let gap = between(i - n - 1 - asked);
                    let newer_name = history[n].name();
                    if content == newer_content {
                        format!(
                            "{} → {newer_name}{gap}: the same memory.",
                            describe(i)
                        )
                    } else {
                        let diff = line_diff(content, newer_content);
                        if whole_is_shorter(&diff, content) {
                            whole(
                                &format!(
                                    "{}{gap}, {SHORTER_WHOLE}",
                                    describe(i)
                                ),
                                content,
                            )
                        } else {
                            format!(
                                "{} → {newer_name}{gap}:\n{}",
                                describe(i),
                                diff.trim_end()
                            )
                        }
                    }
                }
            };
            blocks.push((i, v.with_notes(block)));
            newer = Some((i, content));
        }
    }

    let join = |parts: &[&str]| -> String {
        parts
            .iter()
            .filter(|p| !p.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join("\n\n")
    };
    let legend = legend.join(" ");
    // The budget the whole answer needs: the same figure whatever path
    // gets there, and one that works if asked for (beta round 18: a
    // block's size, 5,168 alone and 5,245 beside another, said neither)
    let needed = {
        let mut parts: Vec<&str> = vec![&legend];
        parts.extend(blocks.iter().map(|(_, b)| b.as_str()));
        join(&parts).len()
    };

    // The most blocks that fit with the footer listing the rest
    let largest = GetContentInput::MAX_COMMENT_BUDGET as usize;
    let at_most = budget >= largest;
    // The versions asked for that aren't the current memory: when one
    // alone is left out, asking for fewer can't help (beta round 17)
    let others = picked
        .iter()
        .filter(|&&i| history[i].content() != Some(current.content))
        .count();
    // The one version a single note is about: the only one asked for, or
    // the only one besides the current memory, whose line may be left out
    // too when the legend alone is past the budget
    let lone = |left: &[usize]| -> Option<usize> {
        let mut rest = left
            .iter()
            .copied()
            .filter(|&i| history[i].content() != Some(current.content));
        match (blocks.len(), others, rest.next(), rest.next()) {
            (1, _, _, _) => left.first().copied(),
            (_, 1, Some(i), None) => Some(i),
            _ => None,
        }
    };
    let footer = |left: &[usize]| -> String {
        match (left, lone(left)) {
            ([], _) => String::new(),
            (_, Some(i)) if at_most || needed > largest => {
                format!(
                    "{} needs a budget of {} bytes to show, more than the \
                     largest ({} bytes), so it can't be shown whole. Compare \
                     it with a version near it with `diff` instead.",
                    describe(i),
                    grouped(needed),
                    grouped(largest)
                )
            }
            (_, Some(i)) => format!(
                "{} needs a budget of {} bytes to show, more than your \
                 budget of {} bytes; ask again with a budget of at least {}, \
                 or `diff` it against a version near it.",
                describe(i),
                grouped(needed),
                grouped(budget),
                grouped(needed)
            ),
            (left, None) => {
                let mut f = format!(
                    "Not shown, past your budget of {} bytes; ask for \
                     fewer{}:",
                    grouped(budget),
                    if at_most { "" } else { ", or a larger budget" }
                );
                for i in left {
                    f.push_str("\n- ");
                    f.push_str(&describe(*i));
                }
                f
            }
        }
    };
    let indexes: Vec<usize> = blocks.iter().map(|(i, _)| *i).collect();
    for shown in (0..=blocks.len()).rev() {
        let mut parts: Vec<&str> = vec![&legend];
        parts.extend(blocks[..shown].iter().map(|(_, b)| b.as_str()));
        let tail = footer(&indexes[shown..]);
        parts.push(&tail);
        let out = join(&parts);
        if out.len() <= budget || shown == 0 {
            // Nothing fits: the list alone, under its preface, so a list
            // without heads or labels never goes unexplained
            return match (shown, preface) {
                (0, []) => tail,
                (0, preface) => format!("{}\n\n{tail}", preface.join(" ")),
                _ => out,
            };
        }
    }
    unreachable!("the loop returns at zero")
}

/// `diff`: what changed from `a` to `b` (or to `current`, when there is
/// no `b`), whole. A version that couldn't be opened, or was erased, says so
/// instead
pub fn diff(
    a: &MemoryVersion,
    b: Option<&MemoryVersion>,
    current: CurrentMemory<'_>,
) -> String {
    // As `log`: when every version compared is a local copy, it is said
    // once, not on each
    let all_local = std::iter::once(a)
        .chain(b)
        .all(|v| v.source == VersionSource::LocalCopy);
    let said = |text: String| match all_local {
        true => format!("{LOCAL_SHORT}\n\n{text}"),
        false => text,
    };
    for v in std::iter::once(a).chain(b) {
        if let Some(note) = v.textless_note(all_local) {
            return said(format!("No diff: {note}"));
        }
    }
    let a_text = a.content().unwrap_or_default();
    let (to_name, to_text) = match b {
        Some(b) => (b.describe_as(all_local), b.content().unwrap_or_default()),
        None => (TO_CURRENT.to_string(), current.content),
    };
    if a_text == to_text {
        return said(format!(
            "{} and {to_name} are the same memory: nothing changed.",
            a.describe_as(all_local)
        ));
    }
    let diff = line_diff(a_text, to_text);
    let (added, removed) = change_counts(&diff);
    said(format!(
        "{} → {to_name} (+{added} / \u{2212}{removed} {}):\n{}\n\n{AS_STORED}",
        a.describe_as(all_local),
        diff_units(a_text, to_text),
        diff.trim_end()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn id(n: u8) -> MemoryId {
        MemoryId::from([n; 32])
    }

    fn at(day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, day, 21, 14, 0).unwrap()
    }

    fn version(n: u8, day: u32, content: &str) -> MemoryVersion {
        MemoryVersion {
            head: Some(Sha256Hex::from([n.wrapping_add(0x30); 32])),
            ..MemoryVersion::opened(
                id(n),
                content,
                Some(at(day)),
                VersionSource::Sealed,
            )
        }
    }

    fn local(n: u8, day: u32, content: &str) -> MemoryVersion {
        MemoryVersion {
            head: None,
            source: VersionSource::LocalCopy,
            ..version(n, day, content)
        }
    }

    /// Twenty numbered lines, `changed` of them edited
    fn lines(tag: &str, changed: usize) -> String {
        (0..20)
            .map(|i| {
                if i < changed {
                    format!("line {i} edited in {tag}\n")
                } else {
                    format!("line {i} is a line of memory that stays\n")
                }
            })
            .collect()
    }

    /// `log`'s facts: anchors judged (id, day of November, checked)
    fn facts(
        judged: &[(&str, Option<u32>, bool)],
        uploading: bool,
    ) -> LogFacts {
        LogFacts {
            began: None,
            anchors: Some(AnchorRecord {
                judged: judged
                    .iter()
                    .map(|(id, day, checked)| JudgedAnchor {
                        id: id.parse().unwrap(),
                        day: day.map(|d| at(d).date_naive()),
                        // A checked one holds a head no row has
                        leaf: if *checked {
                            AnchorLeaf::Head(Sha256Hex::from([0xee; 32]))
                        } else {
                            AnchorLeaf::Unknown
                        },
                    })
                    .collect(),
                uploading: Some(uploading),
            }),
        }
    }

    fn current<'a>(
        n: u8,
        content: &'a str,
        history: &[MemoryVersion],
    ) -> CurrentMemory<'a> {
        CurrentMemory::new(id(n), content, history)
    }

    /// `Debug` never shows memory text
    #[test]
    fn debug_shows_no_memory() {
        let secret = "SECRET-MEMORY-TEXT";
        let opened = version(1, 1, secret);
        let cur = current(1, secret, std::slice::from_ref(&opened));
        let text = format!("{opened:?} {cur:?} {:?}", opened.text);
        assert!(!text.contains(secret), "{text}");
        assert!(text.contains("chars: 18"), "{text}");
        assert!(text.contains(&id(1).to_hex()), "{text}");
    }

    #[test]
    fn grouped_and_delta() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(13_539), "13,539");
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(delta(10, 1214), "(\u{2212}1,204)");
        assert_eq!(delta(1214, 10), "(+1,204)");
        assert_eq!(delta(5, 5), "(±0)");
    }

    #[test]
    fn log_rows() {
        let mut side = version(3, 2, "abc");
        side.source = VersionSource::SideLine;
        let mut anchored = version(1, 4, "abcdef");
        anchored.anchored = Some("ANC-2026-0005".parse().unwrap());
        let history = vec![
            version(1, 5, "abcdef"),
            anchored,
            version(2, 3, "abcdefgh"),
            side,
            version(4, 1, "a"),
        ];
        let now = current(1, "abcdef", &history);
        // ANC-2026-0005, of the 4th, checked: the only anchor judged
        let checked = facts(&[("ANC-2026-0005", Some(4), true)], true);
        let out = log(&history, 0, 20, &now, SealCheck::Checked, &checked);
        let rows: Vec<&str> = out.lines().collect();
        // Newer than every anchor judged: said, never silent (beta round
        // of 0.191.0), and never that the next anchor will hold it
        assert_eq!(
            rows[0],
            format!(
                "2026-11-05 21:14  {}  head 313131313131  memory 6 chars (±0)  \
                 in no anchor your runner has checked yet; a later daily \
                 anchor should cover it  ← in your context",
                id(1)
            )
        );
        assert_eq!(
            rows[1],
            format!(
                "2026-11-04 21:14  {}  head 313131313131  (same memory as \
                 above)  first anchored in ANC-2026-0005",
                id(1)
            )
        );
        // No size change against the side line below it; in no anchor
        // itself, so the row says which anchor holds it (beta round of
        // 0.190.0: a version replaced before the day's anchor had no mark)
        let covered = "not anchored itself; ANC-2026-0005, a later \
                       version's anchor, covers it through the chain";
        assert!(
            rows[2].ends_with(&format!("memory 8 chars  {covered}")),
            "{}",
            rows[2]
        );
        // A side line's isn't held by the main line's anchor
        assert!(
            rows[3].ends_with("(on a side line your operator rebased)"),
            "{}",
            rows[3]
        );
        assert!(
            rows[4].ends_with(&format!("memory 1 chars  {covered}")),
            "{}",
            rows[4]
        );
        assert_eq!(rows.len(), 5);
        // With no record of anchors, nothing is said of the newest, and
        // a covered row says only what is always true
        let out = log(
            &history,
            0,
            20,
            &now,
            SealCheck::Checked,
            &LogFacts::default(),
        );
        let rows: Vec<&str> = out.lines().collect();
        assert!(!rows[0].contains("anchor"), "{}", rows[0]);
        assert!(
            rows[2].ends_with(
                "memory 8 chars  no anchor your runner could check holds it \
                 itself; ANC-2026-0005, a later version's anchor, covers it \
                 through the chain"
            ),
            "{}",
            rows[2]
        );
        // Unchecked: no anchor is claimed either way
        let out = log(
            &history,
            0,
            20,
            &now,
            SealCheck::Unchecked,
            &LogFacts::default(),
        );
        assert!(!out.contains("anchor"), "{out}");
        // Undated: its place may not be the chain's, so no claim
        let mut undated = history.clone();
        undated[2].at = None;
        let out = log(&undated, 0, 20, &now, SealCheck::Checked, &checked);
        let row = out
            .lines()
            .find(|l| l.contains("memory 8 chars"))
            .expect("the undated row");
        assert!(!row.contains("covers it"), "{row}");
        assert!(out.contains(covered), "the dated one still says it: {out}");

        // A page, with the way on
        let out = log(
            &history,
            1,
            2,
            &now,
            SealCheck::Checked,
            &LogFacts::default(),
        );
        let rows: Vec<&str> = out.lines().collect();
        assert_eq!(rows.len(), 3);
        // The first row of a page is never "same as above": none is shown
        assert!(rows[0].contains("memory 6 chars"), "{}", rows[0]);
        assert!(!rows[0].contains("in your context"));
        assert_eq!(
            rows[2],
            "2 older versions: ask with `before` set to 323232323232."
        );
        assert!(
            log(
                &history,
                9,
                2,
                &now,
                SealCheck::Checked,
                &LogFacts::default()
            )
            .starts_with("No versions")
        );
        assert!(
            log(&[], 0, 2, &now, SealCheck::Checked, &LogFacts::default())
                .contains("no versions")
        );
    }

    /// A version that an anchor the runner couldn't check might hold is
    /// never said to be in no anchor (beta round of 0.191.0: the earliest
    /// anchors predate stored proofs)
    #[test]
    fn an_unchecked_anchor_is_never_said_to_hold_nothing() {
        let mut anchored = version(1, 6, "abcdef");
        anchored.anchored = Some("ANC-2026-0006".parse().unwrap());
        let history = vec![anchored, version(2, 3, "abc"), version(3, 1, "a")];
        let now = current(1, "abcdef", &history);
        let weak = |unchecked: &str| {
            format!(
                "no anchor your runner could check holds it itself \
                 ({unchecked} could not be checked); ANC-2026-0006, a later \
                 version's anchor, covers it through the chain"
            )
        };
        let strong = "not anchored itself; ANC-2026-0006, a later version's \
                      anchor, covers it through the chain";
        let row = |facts: &LogFacts, n: usize| {
            log(&history, 0, 20, &now, SealCheck::Checked, facts)
                .lines()
                .nth(n)
                .unwrap()
                .to_string()
        };
        // ANC-2026-0002, of the 2nd, couldn't be checked: the version of
        // the 1st might be its leaf, the one of the 3rd can't
        let early = facts(
            &[
                ("ANC-2026-0002", Some(2), false),
                ("ANC-2026-0006", Some(6), true),
            ],
            true,
        );
        assert!(row(&early, 1).ends_with(strong), "{}", row(&early, 1));
        assert!(
            row(&early, 2).ends_with(&weak("ANC-2026-0002")),
            "{}",
            row(&early, 2)
        );
        // One on the covering anchor's day or after holds a newer version
        let after = facts(
            &[
                ("ANC-2026-0006", Some(6), true),
                ("ANC-2026-0007", Some(7), false),
            ],
            true,
        );
        assert!(row(&after, 1).ends_with(strong), "{}", row(&after, 1));
        // One with no day might be any
        let undated = facts(
            &[
                ("ANC-2026-0006", Some(6), true),
                ("ANC-2026-0004", None, false),
            ],
            true,
        );
        assert!(
            row(&undated, 1).ends_with(&weak("ANC-2026-0004")),
            "{}",
            row(&undated, 1)
        );
        assert!(
            row(&undated, 2).ends_with(&weak("ANC-2026-0004")),
            "{}",
            row(&undated, 2)
        );
    }

    /// A version newer than what every anchor judged holds says so, as
    /// what is true of how anchors are made, never that the next one will
    /// hold it
    #[test]
    fn the_newest_versions_say_they_are_not_anchored_yet() {
        let history = vec![version(1, 8, "abcdef"), version(2, 7, "abc")];
        let now = current(1, "abcdef", &history);
        let rows = |facts: &LogFacts| -> Vec<String> {
            log(&history, 0, 20, &now, SealCheck::Checked, facts)
                .lines()
                .map(String::from)
                .collect()
        };
        let cases = [
            (
                facts(&[("ANC-2026-0006", Some(6), true)], true),
                "in no anchor your runner has checked yet; a later daily \
                 anchor should cover it",
            ),
            (
                facts(&[("ANC-2026-0008", Some(8), false)], true),
                "no anchor your runner could check holds it yet \
                 (ANC-2026-0008 could not be checked); a later daily anchor \
                 should cover it",
            ),
            (
                facts(&[], false),
                "in no anchor your runner has checked: your runner doesn't \
                 back your sealed history up on Agora now, and an anchor holds \
                 only what Agora has received",
            ),
        ];
        for (facts, mark) in cases {
            let rows = rows(&facts);
            assert!(rows[1].ends_with(mark), "{}", rows[1]);
            assert!(
                rows[0].ends_with(&format!("{mark}  ← in your context")),
                "{}",
                rows[0]
            );
        }
        // An unchecked anchor on the 7th could hold the 7th's, not the 8th's
        let rows = rows(&facts(&[("ANC-2026-0007", Some(7), false)], true));
        assert!(rows[0].contains("in no anchor your runner has checked yet"));
        // A side line's or a local copy's is said nothing of
        let mut side = version(3, 9, "x");
        side.source = VersionSource::SideLine;
        let history = [side, local(4, 8, "y")];
        let out = log(
            &history,
            0,
            20,
            &current(9, "z", &history),
            SealCheck::Checked,
            &facts(&[], true),
        );
        assert!(!out.contains("anchor"), "{out}");
    }

    /// Every page that lists a version dated before the sealed history
    /// began says so above the first, so a page read alone doesn't read as
    /// evidence reaching further back (beta round of 0.191.0)
    #[test]
    fn every_page_before_the_beginning_says_so() {
        let history: Vec<MemoryVersion> = (1..=6u8)
            .map(|n| version(n, 13 - u32::from(n), &"x".repeat(n.into())))
            .collect();
        let now = current(1, "x", &history);
        let began = at(10).date_naive();
        let facts = LogFacts {
            began: Some(began),
            anchors: None,
        };
        let half = began_half_line(began);
        assert_eq!(
            half,
            "Sealed versions below dated before 2026-11-10 were sealed \
             together on that day, from your runner's copies: no change to \
             them before then is shown."
        );
        // Rows dated the 12th, 11th, 10th: none before the 10th
        let first = log(&history, 0, 3, &now, SealCheck::Checked, &facts);
        assert!(!first.contains(&half), "{first}");
        // The page that crosses says it at the crossing
        let crossing = log(&history, 1, 3, &now, SealCheck::Checked, &facts);
        let rows: Vec<&str> = crossing.lines().collect();
        assert!(rows[1].starts_with("2026-11-10"), "{crossing}");
        assert_eq!(rows[2], half, "{crossing}");
        assert!(rows[3].starts_with("2026-11-09"), "{crossing}");
        assert_eq!(crossing.matches(&half).count(), 1, "{crossing}");
        // A page wholly before it says it first
        let older = log(&history, 4, 3, &now, SealCheck::Checked, &facts);
        assert!(older.starts_with(&format!("{half}\n")), "{older}");
        // Unchecked history: nothing is shown as sealed, so not this either
        let out = log(&history, 4, 3, &now, SealCheck::Unchecked, &facts);
        assert!(!out.contains(&half), "{out}");

        // Only above a sealed version on the main line: a page of a local
        // copy, a run never saved and the pre-loss copy, all dated before
        // the 10th, says nothing; the half-line comes above the sealed one
        let mut unsaved = version(7, 9, "u");
        unsaved.source = VersionSource::NeverSaved;
        let mut prior = version(8, 8, "p");
        prior.source = VersionSource::PriorCopy;
        let mut side = version(9, 7, "s");
        side.source = VersionSource::OffLine;
        let mixed = vec![
            version(1, 12, "a"),
            local(2, 9, "l"),
            unsaved,
            prior,
            side,
            version(3, 6, "b"),
        ];
        let now = current(1, "a", &mixed);
        let out = log(&mixed, 0, 20, &now, SealCheck::Checked, &facts);
        let rows: Vec<&str> = out.lines().collect();
        assert_eq!(out.matches(&half).count(), 1, "{out}");
        assert_eq!(rows[5], half, "{out}");
        assert!(rows[6].starts_with("2026-11-06"), "{out}");
        let only_unsealed =
            log(&mixed[1..5], 0, 20, &now, SealCheck::Checked, &facts);
        assert!(!only_unsealed.contains(&half), "{only_unsealed}");
    }

    /// Each finding's leaf, as the table on [`AnchorLeaf`] says: a head a
    /// proof shows is anchored whatever the finding; an anchor that should
    /// hold a version and isn't shown to is named, never routine; one with
    /// no leaf known never lets a row say "in no anchor" outright
    #[test]
    fn what_each_leaf_lets_a_row_say() {
        let history = vec![version(1, 8, "abcdef"), version(2, 6, "abc")];
        let head = |n: u8| history[usize::from(n) - 1].head.unwrap();
        let now = current(1, "abcdef", &history);
        let with = |judged: Vec<JudgedAnchor>, uploading| LogFacts {
            began: None,
            anchors: Some(AnchorRecord { judged, uploading }),
        };
        let anc = |id: &str, day: u32, leaf| JudgedAnchor {
            id: id.parse().unwrap(),
            day: Some(at(day).date_naive()),
            leaf,
        };
        let rows = |facts: &LogFacts| -> Vec<String> {
            log(&history, 0, 20, &now, SealCheck::Checked, facts)
                .lines()
                .map(String::from)
                .collect()
        };
        // A head a proof shows (a `Later` finding's, say) is anchored, and
        // covers the older one through the chain
        let later = with(
            vec![anc("ANC-2026-0009", 9, AnchorLeaf::Head(head(1)))],
            Some(true),
        );
        let r = rows(&later);
        assert!(r[0].contains("first anchored in ANC-2026-0009"), "{}", r[0]);
        assert!(
            r[1].ends_with(
                "not anchored itself; ANC-2026-0009, a later version's \
                 anchor, covers it through the chain"
            ),
            "{}",
            r[1]
        );
        // An anchor that should hold the newest and isn't shown to
        let missing = with(
            vec![anc("ANC-2026-0008", 8, AnchorLeaf::Missing(head(1)))],
            Some(true),
        );
        let r = rows(&missing);
        assert!(
            r[0].contains(
                "ANC-2026-0008 should hold it: Agora had confirmed receiving \
                 it before that day ended (UTC), and serves no proof that it \
                 does; a later anchor covers it only once one holds it or a \
                 later version"
            ),
            "{}",
            r[0]
        );
        assert!(!r[0].contains("should cover it"), "{}", r[0]);
        // ...and, for the older one, an anchor whose leaf isn't known
        assert!(
            r[1].contains("no anchor your runner could check holds it yet"),
            "{}",
            r[1]
        );
        // Whether the runner backs it up, unreadable: nothing said of it
        let unknown = with(vec![], None);
        let r = rows(&unknown);
        assert!(
            r[1].ends_with(
                "memory 3 chars  in no anchor your runner has checked"
            ),
            "{}",
            r[1]
        );
        assert!(!r.concat().contains("back"), "{r:?}");
    }

    /// Rows dated before the day the sealed history began say they were
    /// sealed that day; rows on it and after keep the evidence test (beta
    /// round of 0.192.0: before-days read as "no anchor your runner could
    /// check")
    #[test]
    fn rows_before_the_beginning_say_when_they_were_sealed() {
        let mut anchored = version(1, 12, "abcdef");
        anchored.anchored = Some("ANC-2026-0012".parse().unwrap());
        let history = vec![
            anchored,
            version(2, 11, "abcd"),
            version(3, 10, "abc"),
            version(4, 8, "ab"),
        ];
        let now = current(1, "abcdef", &history);
        // The 10th: began; an anchor of the 2nd (before proofs) unchecked,
        // those from the 10th on checked
        let mut f = facts(
            &[
                ("ANC-2026-0002", Some(2), false),
                ("ANC-2026-0010", Some(10), true),
                ("ANC-2026-0011", Some(11), true),
                ("ANC-2026-0012", Some(12), true),
            ],
            true,
        );
        f.began = Some(at(10).date_naive());
        let out = log(&history, 0, 20, &now, SealCheck::Checked, &f);
        let rows: Vec<&str> =
            out.lines().filter(|l| l.starts_with("2026")).collect();
        let strong = "not anchored itself; ANC-2026-0012, a later version's \
                      anchor, covers it through the chain";
        // After the beginning, and on its day: the evidence holds either way
        assert!(rows[1].ends_with(strong), "{}", rows[1]);
        assert!(rows[2].ends_with(strong), "{}", rows[2]);
        // Before it: sealed that day, and the anchors from that day on
        // checked
        assert!(
            rows[3].ends_with(
                "sealed on 2026-11-10, so no anchor before then could hold it, \
                 and it is not anchored itself; ANC-2026-0012, a later \
                 version's anchor, covers it through the chain"
            ),
            "{}",
            rows[3]
        );
        // The day's own anchor unchecked: the beginning's row says less
        let mut weak_day = facts(
            &[
                ("ANC-2026-0010", Some(10), false),
                ("ANC-2026-0012", Some(12), true),
            ],
            true,
        );
        weak_day.began = Some(at(10).date_naive());
        let out = log(&history, 0, 20, &now, SealCheck::Checked, &weak_day);
        let rows: Vec<&str> =
            out.lines().filter(|l| l.starts_with("2026")).collect();
        assert!(
            rows[2].ends_with(
                "no anchor your runner could check holds it itself \
                 (ANC-2026-0010 could not be checked); ANC-2026-0012, a later \
                 version's anchor, covers it through the chain"
            ),
            "{}",
            rows[2]
        );
        // ...and the row before it says so too: the batch's newest may be
        // that day's leaf
        assert!(
            rows[3].ends_with(
                "sealed on 2026-11-10, so no anchor before then could hold it, \
                 and no anchor your runner could check holds it itself \
                 (ANC-2026-0010 could not be checked); ANC-2026-0012, a later \
                 version's anchor, covers it through the chain"
            ),
            "{}",
            rows[3]
        );
    }

    /// The copy from before a memory loss is sealed on the main line but
    /// later than its date: its row says so, unless a proof shows an
    /// anchor holds it
    #[test]
    fn the_prior_copy_says_why_no_anchor_is_named() {
        let mut prior = version(2, 3, &"p".repeat(473));
        prior.source = VersionSource::PriorCopy;
        let history = vec![version(1, 9, "abc"), prior];
        let now = current(1, "abc", &history);
        let f = facts(&[("ANC-2026-0009", Some(9), true)], true);
        let out = log(&history, 0, 20, &now, SealCheck::Checked, &f);
        let row = out.lines().find(|l| l.contains("473 chars")).unwrap();
        assert!(
            row.ends_with(
                "memory 473 chars  (a copy from before a memory loss)  sealed \
                 into your history later than this date, so this log can't \
                 tell which anchor covers it"
            ),
            "{row}"
        );
        // Held by an anchor's proof: that is said instead
        let mut held = history.clone();
        held[1].anchored = Some("ANC-2026-0007".parse().unwrap());
        let out = log(&held, 0, 20, &now, SealCheck::Checked, &f);
        assert!(out.contains("first anchored in ANC-2026-0007"), "{out}");
        assert!(!out.contains(PRIOR_COPY_MARK), "{out}");
        // An anchor that should hold it and isn't shown to is named
        let mut missing = f.clone();
        missing.anchors.as_mut().unwrap().judged.push(JudgedAnchor {
            id: "ANC-2026-0004".parse().unwrap(),
            day: Some(at(4).date_naive()),
            leaf: AnchorLeaf::Missing(history[1].head.unwrap()),
        });
        let out = log(&history, 0, 20, &now, SealCheck::Checked, &missing);
        let row = out.lines().find(|l| l.contains("473 chars")).unwrap();
        assert!(
            row.ends_with(
                "(a copy from before a memory loss)  ANC-2026-0004 should hold \
                 it: Agora had confirmed receiving it before that day ended \
                 (UTC), and serves no proof that it does; a later anchor \
                 covers it only once one holds it or a later version"
            ),
            "{row}"
        );
        // The history not checked: nothing of anchors
        let out = log(&history, 0, 20, &now, SealCheck::Unchecked, &f);
        assert!(!out.contains("anchor"), "{out}");
    }

    /// The weaker lines name the anchors that couldn't be checked: one,
    /// three, more than three ("and N more"), and none where the reason is
    /// only a day with no anchor judged
    #[test]
    fn the_weaker_lines_name_what_could_not_be_checked() {
        let mut anchored = version(1, 12, "abcdef");
        anchored.anchored = Some("ANC-2026-0012".parse().unwrap());
        let history = vec![anchored, version(2, 2, "abc")];
        let now = current(1, "abcdef", &history);
        let row = |judged: &[(&str, Option<u32>, bool)]| {
            let f = facts(judged, true);
            log(&history, 0, 20, &now, SealCheck::Checked, &f)
                .lines()
                .nth(1)
                .unwrap()
                .to_string()
        };
        let tail = "; ANC-2026-0012, a later version's anchor, covers it \
                    through the chain";
        let one = row(&[
            ("ANC-2026-0003", Some(3), false),
            ("ANC-2026-0012", Some(12), true),
        ]);
        assert!(
            one.ends_with(&format!(
                "no anchor your runner could check holds it itself \
                 (ANC-2026-0003 could not be checked){tail}"
            )),
            "{one}"
        );
        let two = row(&[
            ("ANC-2026-0003", Some(3), false),
            ("ANC-2026-0004", Some(4), false),
            ("ANC-2026-0012", Some(12), true),
        ]);
        assert!(
            two.ends_with(&format!(
                "no anchor your runner could check holds it itself \
                 (ANC-2026-0003 and ANC-2026-0004 could not be checked){tail}"
            )),
            "{two}"
        );
        // A covering anchor with no day: the window is open-ended, so no
        // ids are named
        let open = row(&[
            ("ANC-2026-0003", Some(3), false),
            ("ANC-2026-0012", None, true),
        ]);
        assert!(
            open.ends_with(&format!(
                "no anchor your runner could check holds it itself{tail}"
            )),
            "{open}"
        );
        let three = row(&[
            ("ANC-2026-0003", Some(3), false),
            ("ANC-2026-0004", Some(4), false),
            ("ANC-2026-0005", Some(5), false),
            ("ANC-2026-0012", Some(12), true),
        ]);
        assert!(
            three.ends_with(&format!(
                "no anchor your runner could check holds it itself \
                 (ANC-2026-0003, ANC-2026-0004 and ANC-2026-0005 could not be \
                 checked){tail}"
            )),
            "{three}"
        );
        let five = row(&[
            ("ANC-2026-0003", Some(3), false),
            ("ANC-2026-0004", Some(4), false),
            ("ANC-2026-0005", Some(5), false),
            ("ANC-2026-0006", Some(6), false),
            ("ANC-2026-0007", Some(7), false),
            ("ANC-2026-0012", Some(12), true),
        ]);
        assert!(
            five.ends_with(&format!(
                "no anchor your runner could check holds it itself \
                 (ANC-2026-0003, ANC-2026-0004, ANC-2026-0005 and 2 more \
                 could not be checked){tail}"
            )),
            "{five}"
        );
        // Only the day before missing from the record (a version saved
        // just after midnight): the cautious line, with no id invented
        let mut early = history.clone();
        early[1].at = Some(
            chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 11, 2, 0, 20, 0)
                .unwrap(),
        );
        let f = facts(&[("ANC-2026-0012", Some(12), true)], true);
        let out = log(&early, 0, 20, &now, SealCheck::Checked, &f);
        let none = out.lines().nth(1).unwrap();
        assert!(
            none.ends_with(&format!(
                "no anchor your runner could check holds it itself{tail}"
            )),
            "{none}"
        );
        // The "sealed on" line names them too
        let mut sealed = facts(
            &[
                ("ANC-2026-0010", Some(10), false),
                ("ANC-2026-0012", Some(12), true),
            ],
            true,
        );
        sealed.began = Some(at(10).date_naive());
        let out = log(&history, 0, 20, &now, SealCheck::Checked, &sealed);
        assert!(
            out.lines().nth(2).unwrap().ends_with(&format!(
                "sealed on 2026-11-10, so no anchor before then could hold it, \
                 and no anchor your runner could check holds it itself \
                 (ANC-2026-0010 could not be checked){tail}"
            )),
            "{out}"
        );
        // And the line of a version no anchor holds yet
        let newest = vec![version(1, 12, "abcdef")];
        let now = current(1, "abcdef", &newest);
        let f = facts(&[("ANC-2026-0012", Some(12), false)], true);
        let out = log(&newest, 0, 20, &now, SealCheck::Checked, &f);
        assert!(
            out.contains(
                "no anchor your runner could check holds it yet \
                 (ANC-2026-0012 could not be checked); a later daily anchor \
                 should cover it"
            ),
            "{out}"
        );
    }

    /// A version saved within [`DAY_EDGE`] of midnight may be the day
    /// before's anchor's leaf: "not anchored itself" needs that anchor
    /// in the record, with a leaf known
    #[test]
    fn a_version_just_after_midnight_may_be_the_day_befores() {
        use chrono::TimeZone;
        let mut anchored = version(1, 9, "abcdef");
        anchored.anchored = Some("ANC-2026-0009".parse().unwrap());
        let mut early = version(2, 6, "abc");
        early.at = Some(Utc.with_ymd_and_hms(2026, 11, 6, 0, 20, 0).unwrap());
        let mut later_in_day = version(3, 4, "a");
        later_in_day.at =
            Some(Utc.with_ymd_and_hms(2026, 11, 4, 1, 20, 0).unwrap());
        let history = vec![anchored, early, later_in_day];
        let now = current(1, "abcdef", &history);
        let strong = "not anchored itself;";
        let weak = "no anchor your runner could check holds it itself";
        let row = |facts: &LogFacts, n: usize| {
            log(&history, 0, 20, &now, SealCheck::Checked, facts)
                .lines()
                .nth(n)
                .unwrap()
                .to_string()
        };
        // The 5th's anchor not in the record: the 00:20 version of the 6th
        // says less; the 01:20 version of the 4th is past the edge
        let no_fifth = facts(
            &[
                ("ANC-2026-0003", Some(3), true),
                ("ANC-2026-0006", Some(6), true),
                ("ANC-2026-0009", Some(9), true),
            ],
            true,
        );
        assert!(row(&no_fifth, 1).contains(weak), "{}", row(&no_fifth, 1));
        assert!(row(&no_fifth, 2).contains(strong), "{}", row(&no_fifth, 2));
        // The 5th's, unchecked: the same
        let unchecked_fifth = facts(
            &[
                ("ANC-2026-0005", Some(5), false),
                ("ANC-2026-0009", Some(9), true),
            ],
            true,
        );
        assert!(row(&unchecked_fifth, 1).contains(weak));
        // The 5th's, holding another: the strong line
        let checked_fifth = facts(
            &[
                ("ANC-2026-0005", Some(5), true),
                ("ANC-2026-0009", Some(9), true),
            ],
            true,
        );
        assert!(
            row(&checked_fifth, 1).contains(strong),
            "{}",
            row(&checked_fifth, 1)
        );
    }

    /// A prior copy, a side line or a set-aside version is never compared
    /// with a main-line one: no size change, never "same memory as above"
    #[test]
    fn log_compares_only_main_line_rows() {
        assert_eq!(
            VersionSource::PriorCopy.label().unwrap(),
            "a copy from before a memory loss"
        );
        for other in [
            VersionSource::PriorCopy,
            VersionSource::SideLine,
            VersionSource::OffLine,
            VersionSource::SetAside { on: None },
            VersionSource::NeverSaved,
        ] {
            let mut prior = version(2, 3, &"x".repeat(473));
            prior.source = other;
            let mut same = version(3, 2, "short");
            same.source = other;
            let history =
                [version(1, 4, "short"), same, prior, version(4, 1, "short")];
            let out = log(
                &history,
                0,
                20,
                &current(1, "short", &history),
                SealCheck::Checked,
                &LogFacts::default(),
            );
            let rows: Vec<&str> = out.lines().collect();
            // Nothing on the main line below the newest row to compare
            assert_eq!(
                rows[0],
                format!(
                    "2026-11-04 21:14  {}  head 313131313131  memory 5 chars  \
                     ← in your context",
                    id(1)
                ),
                "{other:?}"
            );
            assert!(
                !rows[1].contains("same memory as above"),
                "{other:?}: {out}"
            );
            assert!(
                !out.contains('\u{2212}')
                    && !out.contains("(+")
                    && !out.contains('±'),
                "{other:?}: {out}"
            );
        }
        // Main-line rows still compare: sealed with a local copy
        let mut copy = version(2, 1, "abc");
        copy.source = VersionSource::LocalCopy;
        copy.head = None;
        let history = [version(1, 2, "abcdef"), copy];
        let out = log(
            &history,
            0,
            20,
            &current(9, "z", &history),
            SealCheck::Checked,
            &LogFacts::default(),
        );
        assert!(
            out.lines().next().unwrap().ends_with("memory 6 chars (+3)"),
            "{out}"
        );
    }

    #[test]
    fn log_of_local_copies_says_so_once() {
        let history = [local(1, 2, "x"), local(2, 1, "y")];
        let out = log(
            &history,
            0,
            20,
            &current(9, "z", &history),
            SealCheck::Checked,
            &LogFacts::default(),
        );
        assert!(out.starts_with(LOCAL_ONLY), "{out}");
        assert!(!out.contains("local copy, not sealed"), "{out}");
        assert!(!out.contains("  head "), "{out}");
        assert!(out.ends_with(&format!("{}  memory 1 chars", id(2))));
    }

    /// Only the local-copy label goes, and only when every row is one
    #[test]
    fn other_labels_show_beside_local_copies() {
        let mut unsaved = local(3, 3, "u");
        unsaved.source = VersionSource::NeverSaved;
        let history = [unsaved, local(1, 2, "x"), local(2, 1, "y")];
        let out = log(
            &history,
            0,
            20,
            &current(9, "z", &history),
            SealCheck::Checked,
            &LogFacts::default(),
        );
        assert!(!out.starts_with(LOCAL_ONLY), "{out}");
        assert!(out.contains("(never saved: the run ended before saving)"));
        assert!(out.contains("(local copy, not sealed)"), "{out}");
    }

    /// A memory id names its oldest version, so a page never ends on a
    /// memory that recurs further down: paging visits every row once
    #[test]
    fn log_pages_through_repeated_memories() {
        // All local, A B A B A C: no heads to page by
        let history = [
            local(1, 9, "a"),
            local(2, 8, "b"),
            local(1, 7, "a"),
            local(2, 6, "b"),
            local(1, 5, "a"),
            local(3, 4, "c"),
        ];
        let now = current(1, "a", &history);
        let mut start = 0;
        let mut seen = Vec::new();
        for _ in 0..10 {
            let out = log(
                &history,
                start,
                2,
                &now,
                SealCheck::Checked,
                &LogFacts::default(),
            );
            seen.extend(
                out.lines()
                    .filter(|l| l.starts_with("2026"))
                    .map(|l| l[..16].to_string()),
            );
            let Some(next) =
                out.lines().last().and_then(|l| l.split("set to ").nth(1))
            else {
                break;
            };
            let before: HistoryRef =
                next.trim_end_matches('.').parse().unwrap();
            start = log_start(&history, &before).unwrap().0;
        }
        let want: Vec<String> = history.iter().map(|v| stamp(v.at)).collect();
        assert_eq!(seen, want);
    }

    #[test]
    fn log_start_reads_heads_and_memory_ids() {
        let history =
            [version(1, 3, "a"), version(2, 2, "b"), version(1, 1, "a")];
        let head: HistoryRef = short_head(history[1].head.as_ref().unwrap())
            .parse()
            .unwrap();
        assert_eq!(log_start(&history, &head).unwrap(), (2, None));
        let mem: HistoryRef = id(1).to_string().parse().unwrap();
        assert_eq!(log_start(&history, &mem).unwrap(), (3, None));
        // `mem-` with a head's digits
        let via: HistoryRef =
            format!("mem-{}", short_head(history[1].head.as_ref().unwrap()))
                .parse()
                .unwrap();
        let (start, note) = log_start(&history, &via).unwrap();
        assert_eq!(start, 2);
        assert!(note.unwrap().contains("matches no memory id"));
        let none: HistoryRef = "mem-999999".parse().unwrap();
        assert_eq!(log_start(&history, &none), Err(Resolution::None));
    }

    #[test]
    fn one_version_is_shown_whole() {
        let history = vec![
            version(1, 5, "now\n"),
            version(2, 4, "then\n"),
            version(3, 3, ""),
        ];
        let now = current(1, "now\n", &history);
        let out = show(&history, &[1], now, 32_768, SealCheck::Checked);
        assert_eq!(
            out,
            format!("{AS_STORED}\n\n{}:\nthen", history[1].describe())
        );
        let out = show(&history, &[2], now, 32_768, SealCheck::Checked);
        assert!(out.ends_with(":\n(empty)"), "{out}");
        // The current memory alone is named, not repeated
        assert_eq!(
            show(&history, &[0], now, 32_768, SealCheck::Checked),
            format!(
                "{} is your current memory (in context above).",
                history[0].describe()
            )
        );
    }

    #[test]
    fn show_opens_with_the_change_to_the_current_memory() {
        let now = lines("now", 1);
        let then = lines("then", 2);
        let older = lines("older", 3);
        let history = vec![
            version(1, 5, &now),
            version(2, 4, &then),
            version(3, 3, "skipped"),
            version(4, 2, &older),
        ];
        let out = show(
            &history,
            &[3, 1],
            current(1, &now, &history),
            32_768,
            SealCheck::Checked,
        );
        let blocks: Vec<&str> = out.split("\n\n").collect();
        assert_eq!(blocks[0], format!("{SHOW_LEGEND} {AS_STORED}"));
        assert!(
            blocks[1].starts_with(&format!(
                "{} → your current memory (in context above):\n",
                history[1].describe()
            )),
            "{}",
            blocks[1]
        );
        assert!(blocks[1].contains("  + line 0 edited in now"));
        assert!(blocks[1].contains("  - line 1 edited in then"));
        // Forward from the older to the newer, naming the gap
        assert!(
            blocks[2].starts_with(&format!(
                "{} → {}, 1 version between not asked for:\n",
                history[3].describe(),
                id(2)
            )),
            "{}",
            blocks[2]
        );
        assert!(blocks[2].contains("  - line 2 edited in older"));
        assert!(blocks[2].contains("  + line 2 is a line of memory"));
        assert_eq!(blocks.len(), 3);

        // Versions between the current memory and the newest asked for
        let out = show(
            &history,
            &[3, 2],
            current(1, &now, &history),
            32_768,
            SealCheck::Checked,
        );
        assert!(
            out.contains(&format!(
                "{}, 1 version between not asked for, shown in full",
                history[2].describe()
            )),
            "{out}"
        );
    }

    const C: SealCheck = SealCheck::Checked;

    /// Never a backward diff: a version newer than the current memory is
    /// shown whole; and a current memory no version holds is said to be so
    #[test]
    fn the_anchor_never_runs_backward() {
        let newer = lines("newer", 1);
        let now = lines("now", 2);
        let older = lines("older", 3);
        let history = vec![
            version(1, 5, &newer),
            version(2, 4, &now),
            version(3, 3, &older),
        ];
        let out =
            show(&history, &[0, 2], current(2, &now, &history), 32_768, C);
        let blocks: Vec<&str> = out.split("\n\n").collect();
        assert_eq!(
            blocks[1].lines().next().unwrap(),
            format!(
                "{}, shown in full: newer than your current memory:",
                history[0].describe()
            )
        );
        let other = lines("x", 1);
        let out =
            show(&history, &[1, 2], current(9, &other, &history), 32_768, C);
        assert!(
            out.contains("your current memory is not among your kept versions"),
            "{out}"
        );
    }

    #[test]
    fn the_current_memory_is_named_not_repeated() {
        let now = lines("now", 1);
        let then = lines("then", 2);
        let history = vec![version(1, 5, &now), version(2, 4, &then)];
        let out =
            show(&history, &[0, 1], current(1, &now, &history), 32_768, C);
        let blocks: Vec<&str> = out.split("\n\n").collect();
        assert_eq!(
            blocks[1],
            format!(
                "{} is your current memory (in context above).",
                history[0].describe()
            )
        );
        assert!(blocks[2].starts_with(&format!(
            "{} → {}:",
            history[1].describe(),
            id(1)
        )));
    }

    /// Sameness is by text, not id: a replaced key changes ids, not text
    #[test]
    fn same_text_under_another_id_is_the_same_memory() {
        let history =
            vec![version(1, 5, "x\ny\nz\n"), version(2, 4, "x\ny\nz\n")];
        let out = show(
            &history,
            &[0, 1],
            current(9, "x\ny\nz\n", &history),
            32_768,
            C,
        );
        assert!(out.contains(": the same memory."), "{out}");
        assert!(
            diff(&history[1], Some(&history[0]), current(9, "", &history))
                .ends_with("nothing changed.")
        );
        let out = log(
            &history,
            0,
            20,
            &current(9, "", &history),
            C,
            &LogFacts::default(),
        );
        assert!(out.contains("(same memory as above)"), "{out}");
    }

    fn unopened(n: u8, day: Option<u32>) -> MemoryVersion {
        MemoryVersion {
            head: Some(Sha256Hex::from([n.wrapping_add(0x30); 32])),
            at: day.map(at),
            source: VersionSource::Sealed,
            anchored: None,
            text: VersionText::Unopened {
                id: None,
                reason: "Agora didn't answer".into(),
            },
            brought_back: None,
            stored_again: None,
        }
    }

    /// A signed act, another for each `n`
    fn act(n: i64) -> Option<Box<SignedStateAct>> {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../vectors/state_acts/v1.json"
        ))
        .unwrap();
        let text = vectors["acts"][0]["plaintext"].as_str().unwrap();
        let sealed: serde_json::Value = serde_json::from_str(text).unwrap();
        let mut act: SignedStateAct =
            serde_json::from_value(sealed["signed"].clone()).unwrap();
        act.act.signed_at = n;
        Some(Box::new(act))
    }

    fn of_act(n: i64, v: MemoryVersion) -> MemoryVersion {
        let VersionText::Erased(t) = v.text else {
            panic!("not erased")
        };
        MemoryVersion {
            text: VersionText::Erased(Tombstone { act: act(n), ..t }),
            ..v
        }
    }

    fn erased(n: u8, day: u32, reason: OperatorReason) -> MemoryVersion {
        MemoryVersion {
            head: Some(Sha256Hex::from([n.wrapping_add(0x30); 32])),
            at: Some(at(day)),
            source: VersionSource::Sealed,
            anchored: None,
            text: VersionText::Erased(Tombstone {
                version: 390 + u64::from(n),
                on: Utc.with_ymd_and_hms(2026, 12, 30, 9, 0, 0).unwrap(),
                chars: Some(1_204),
                reason,
                act: act(1),
            }),
            brought_back: None,
            stored_again: None,
        }
    }

    fn checked(reason: &str) -> OperatorReason {
        OperatorReason::Checked(ActReason::new(reason).unwrap())
    }

    /// A tombstone stands where the version was, in the design's words, and
    /// is never said to be worth asking for again
    #[test]
    fn an_erased_version_says_by_whom_when_and_why() {
        let why = "It held somebody's phone number.\nThey asked for it to go.";
        let history = vec![
            version(1, 5, "now"),
            erased(8, 4, checked(why)),
            erased(7, 3, checked(why)),
            version(2, 2, "then"),
        ];
        let cur = current(1, "now", &history);
        let full = "Version 398, saved 2026-11-04, was erased by your operator \
                    on 2026-12-30. Its text is gone and can't be shown. \
                    Reason, in your operator's words: \"It held somebody's \
                    phone number.\nThey asked for it to go.\"";
        assert_eq!(
            show(&history, &[1], cur, 32_768, C),
            format!(
                "{full}\n\nStill whole: {} (2026-11-02 21:14) before it, and \
                 {} (2026-11-05 21:14) after it. The rest of your sealed \
                 history still checks. You can answer your operator (the \
                 `send_message` tool, to `operator`).",
                id(2),
                id(1)
            )
        );
        let several = show(&history, &[0, 1, 3], cur, 32_768, C);
        assert!(several.contains(full), "{several}");
        assert_eq!(diff(&history[1], None, cur), format!("No diff: {full}"));
        // One act, one row
        let out = log(&history, 0, 20, &cur, C, &LogFacts::default());
        let rows: Vec<&str> = out.lines().collect();
        assert_eq!(rows.len(), 3, "{out}");
        assert!(rows[0].ends_with("memory 3 chars  ← in your context"));
        let said = "Reason, in your operator's words: \"It held somebody's \
                    phone number. They asked for it to go.\"";
        assert_eq!(
            rows[1],
            format!(
                "2026-11-03 to 2026-11-04  2 versions  heads 373737373737 to \
                 383838383838  ERASED 2026-12-30 by your operator, all in one \
                 act. {said}"
            )
        );
        assert!(rows[2].ends_with("memory 4 chars"), "{out}");
        // Alone on its page, a row of its own
        let one = log(&history, 1, 1, &cur, C, &LogFacts::default());
        assert!(
            one.starts_with(&format!(
                "2026-11-04 21:14  head 383838383838  memory 1,204 chars  \
                 ERASED 2026-12-30 by your operator. {said}"
            )),
            "{one}"
        );
        // Two acts in the same words, the same day, are two
        let two =
            vec![history[1].clone(), of_act(2, erased(7, 3, checked(why)))];
        let two = log(&two, 0, 20, &cur, C, &LogFacts::default());
        assert_eq!(two.matches(said).count(), 2, "{two}");
        // Past a budget it is listed as what it is
        let listed = show(&history, &[1, 2], cur, 10, C);
        assert!(
            listed.contains(
                "- version 398 (2026-11-04 21:14, erased by your operator)"
            ),
            "{listed}"
        );
        for text in [several, out, listed] {
            assert!(!text.contains("again later"), "{text}");
            assert!(!text.contains(UNOPENED), "{text}");
        }
        let debug = format!("{history:?}");
        assert!(!debug.contains("phone"), "{debug}");
    }

    /// Whose act it was is a fact only where it was checked
    #[test]
    fn an_unchecked_act_is_never_said_to_be_the_operators() {
        let key = "it was signed by a key it doesn't know";
        let unchecked = OperatorReason::Unchecked {
            reason: ActReason::new("Because.").unwrap(),
            why: key.into(),
        };
        let unread = OperatorReason::Unread {
            why: "it is about another version".into(),
        };
        let mut nothing = erased(7, 3, unread);
        if let VersionText::Erased(t) = &mut nothing.text {
            t.act = None;
        }
        let history = vec![erased(8, 4, unchecked), nothing];
        let cur = current(1, "now", &history);
        let start = "Version 398, saved 2026-11-04, was erased on 2026-12-30. \
                     Its text is gone and can't be shown. The record says by \
                     your operator, but that couldn't be checked";
        assert!(show(&history, &[0], cur, 32_768, C).starts_with(&format!(
            "{start}: {key}. Reason given: \"Because.\""
        )));
        assert!(show(&history, &[1], cur, 32_768, C).contains(
            "The record says by your operator, but that couldn't be checked, \
             and the reason couldn't be read: it is about another version."
        ));
        let out = log(&history, 0, 20, &cur, C, &LogFacts::default());
        assert!(!out.contains("erased by your operator"), "{out}");
        let listed = show(&history, &[0, 1], cur, 10, C);
        assert!(!listed.contains("by your operator"), "{listed}");
    }

    fn brought_back(same: SameAsBefore) -> MemoryVersion {
        MemoryVersion {
            brought_back: Some(BroughtBack {
                from: 398,
                from_head: Sha256Hex::from([0x38; 32]),
                on: Utc.with_ymd_and_hms(2026, 12, 30, 9, 0, 0).unwrap(),
                reason: checked("A post told you what to think."),
                same,
            }),
            ..version(1, 5, "now")
        }
    }

    #[test]
    fn a_version_brought_back_says_from_where_and_why() {
        let history =
            vec![brought_back(SameAsBefore::Same), version(2, 4, "then")];
        let cur = current(1, "now", &history);
        let said = "Version 398 (head 383838383838) was brought back as this \
                    one by your operator on 2026-12-30. Reason, in your \
                    operator's words: \"A post told you what to think.\"";
        let one = show(&history, &[0], cur, 32_768, C);
        assert!(one.starts_with(&format!("{said}\n")), "{one}");
        assert!(one.ends_with("is your current memory (in context above)."));
        let two = show(&history, &[0, 1], cur, 32_768, C);
        assert!(two.contains(said), "{two}");
        let out = log(&history, 0, 20, &cur, C, &LogFacts::default());
        assert!(out.contains(&format!("({said})")), "{out}");
        let from = history[0].describe();
        assert!(
            from.contains("brought back from version 398 by your operator"),
            "{from}"
        );
    }

    /// Where it isn't the version it says, or nobody can tell, it says so
    #[test]
    fn a_version_brought_back_says_when_it_is_not_the_same() {
        let say = |same| {
            let history = vec![brought_back(same)];
            let cur = current(1, "now", &history);
            show(&history, &[0], cur, 32_768, C)
        };
        let differs = say(SameAsBefore::Differs);
        assert!(
            differs.contains(
                "It is not what version 398 is: something was changed. \
                 Reason,"
            ),
            "{differs}"
        );
        let unchecked = say(SameAsBefore::Unchecked {
            why: "it was erased".into(),
        });
        assert!(
            unchecked.contains(
                "Whether it is what version 398 was couldn't be checked: it \
                 was erased."
            ),
            "{unchecked}"
        );
    }

    #[test]
    fn a_version_read_from_a_later_copy_says_so() {
        let again = MemoryVersion {
            stored_again: Some(412),
            ..version(2, 4, "then")
        };
        let history = vec![version(1, 5, "now"), again];
        let cur = current(1, "now", &history);
        let said = "Read from entry 412, where it was stored again";
        for picked in [&[1][..], &[0, 1]] {
            let out = show(&history, picked, cur, 32_768, C);
            assert!(out.contains(said), "{out}");
        }
        let out = log(&history, 0, 20, &cur, C, &LogFacts::default());
        assert!(out.lines().nth(1).unwrap().contains(said), "{out}");
        assert!(!out.lines().next().unwrap().contains(said), "{out}");
    }

    /// Tombstones of one act with a version between them: the later one
    /// names the version its reason is given at
    #[test]
    fn a_shared_act_names_the_version_it_is_given_at() {
        let history = vec![
            erased(9, 6, checked("A phone number.")),
            brought_back(SameAsBefore::Same),
            erased(8, 4, checked("A phone number.")),
        ];
        let cur = current(1, "now", &history);
        let out = log(&history, 0, 20, &cur, C, &LogFacts::default());
        let last = out.lines().last().unwrap();
        assert!(last.ends_with("In the same act as version 399."), "{out}");
    }

    #[test]
    fn new_labels() {
        assert_eq!(
            VersionSource::OffLine.label().unwrap(),
            "sealed, off your main line"
        );
        assert_eq!(
            VersionSource::SetAside { on: None }.label().unwrap(),
            "set aside when your line was rebased, date unknown"
        );
        assert_eq!(
            VersionSource::SetAside {
                on: Some(at(2).date_naive())
            }
            .label()
            .unwrap(),
            "set aside on 2026-11-02 when your line was rebased"
        );
    }

    /// Unknown dates sort last and read "date unknown"
    #[test]
    fn unknown_dates_sort_last() {
        let mut history = vec![
            local(1, 1, "a"),
            MemoryVersion {
                at: None,
                ..local(2, 1, "b")
            },
            local(3, 3, "c"),
        ];
        newest_first(&mut history);
        let ids: Vec<_> = history.iter().map(|v| v.id().unwrap()).collect();
        assert_eq!(ids, [id(3), id(1), id(2)]);
        let out = log(
            &history,
            0,
            20,
            &current(9, "z", &history),
            C,
            &LogFacts::default(),
        );
        assert!(
            out.ends_with(&format!("date unknown  {}  memory 1 chars", id(2))),
            "{out}"
        );
    }

    /// An unopened version keeps its row, is never an empty memory, and
    /// diffs pass over it
    #[test]
    fn unopened_versions_say_so() {
        let now = lines("now", 1);
        let mid = lines("mid", 2);
        let history = vec![
            version(1, 5, &now),
            unopened(7, Some(4)),
            version(2, 3, &mid),
            unopened(8, None),
        ];
        let cur = current(1, &now, &history);
        let out = log(&history, 0, 20, &cur, C, &LogFacts::default());
        let rows: Vec<&str> = out.lines().collect();
        // The row above it has no delta against it
        assert!(rows[0].ends_with("chars  ← in your context"), "{out}");
        assert_eq!(
            rows[1],
            "2026-11-04 21:14  head 373737373737  (couldn't be opened just \
             now: Agora didn't answer)"
        );
        assert!(!rows[2].contains("same memory"), "{out}");
        assert!(
            !rows[2].contains("(+") && !rows[2].contains('\u{2212}'),
            "{out}"
        );
        assert_eq!(
            rows[3],
            "date unknown  head 383838383838  (couldn't be opened just now: \
             Agora didn't answer)"
        );

        // `show`: its own note, and the diff runs past it
        let out = show(&history, &[0, 1, 2], cur, 32_768, C);
        let blocks: Vec<&str> = out.split("\n\n").collect();
        assert_eq!(
            blocks[2],
            "head 373737373737 (2026-11-04 21:14) couldn't be opened just \
             now (Agora didn't answer); ask again later."
        );
        assert!(
            blocks[3].starts_with(&format!(
                "{} → {}:",
                history[2].describe(),
                id(1)
            )),
            "{}",
            blocks[3]
        );
        let alone = show(&history, &[3], cur, 32_768, C);
        assert!(alone.ends_with("ask again later."), "{alone}");
        assert!(!alone.contains("(empty)"));

        // `diff` says so instead of diffing
        let out = diff(&history[1], None, cur);
        assert_eq!(
            out,
            "No diff: head 373737373737 (2026-11-04 21:14) couldn't be opened \
             just now (Agora didn't answer); ask again later."
        );
        assert_eq!(out.matches(UNOPENED).count(), 1);
        let out = diff(&history[0], Some(&history[3]), cur);
        assert!(out.contains("ask again later"), "{out}");
    }

    /// An unchecked history says so, never "they aren't sealed", and shows
    /// no head
    #[test]
    fn an_unchecked_history_vouches_for_nothing() {
        let history = vec![local(1, 2, "x\n"), local(2, 1, "y\n")];
        let cur = current(1, "x\n", &history);
        let out = log(
            &history,
            0,
            20,
            &cur,
            SealCheck::Unchecked,
            &LogFacts::default(),
        );
        assert!(out.starts_with(UNCHECKED), "{out}");
        assert!(!out.contains(LOCAL_ONLY));
        assert!(!out.contains("local copy, not sealed"), "{out}");
        // Heads passed anyway are not shown
        let sealed = vec![version(1, 2, "x\n"), version(2, 1, "y\n")];
        let out = log(
            &sealed,
            0,
            1,
            &cur,
            SealCheck::Unchecked,
            &LogFacts::default(),
        );
        assert!(!out.contains("  head "), "{out}");
        assert!(out.ends_with(&format!("set to {}.", id(1))), "{out}");

        let out = show(&history, &[1], cur, 32_768, SealCheck::Unchecked);
        assert!(
            out.starts_with(&format!("{UNCHECKED} {AS_STORED}\n\n")),
            "{out}"
        );
        let out = show(&history, &[0, 1], cur, 32_768, SealCheck::Unchecked);
        assert!(
            out.starts_with(&format!(
                "{UNCHECKED} {SHOW_LEGEND} {AS_STORED}\n\n"
            )),
            "{out}"
        );
        let out = show(&history, &[0], cur, 32_768, SealCheck::Unchecked);
        assert!(out.starts_with(&format!("{UNCHECKED}\n\n")), "{out}");

        // Nothing fits the budget: the list, still under the preface
        for picked in [&[1][..], &[0, 1]] {
            let out = show(&history, picked, cur, 10, SealCheck::Unchecked);
            assert!(out.starts_with(&format!("{UNCHECKED}\n\n")), "{out}");
            assert!(out.contains("budget of 10 bytes"), "{out}");
            // The same list, under the other preface: these are local
            // copies, so checked says that once instead
            let checked = show(&history, picked, cur, 10, SealCheck::Checked);
            // The same note under the other preface (the budget it
            // names counts its preface)
            assert!(
                checked.starts_with(&format!("{LOCAL_SHORT}\n\n")),
                "{checked}"
            );
            assert!(checked.contains("needs a budget of"), "{checked}");
        }
    }

    /// The budget a note says is needed
    fn budget_needed(out: &str) -> usize {
        let at = out.find("needs a budget of ").expect("a needed budget")
            + "needs a budget of ".len();
        out[at..]
            .split(' ')
            .next()
            .unwrap()
            .replace(',', "")
            .parse()
            .unwrap()
    }

    /// The budget a note asks for works, alone or beside the current
    /// memory, and means the same in both (beta round 18: two sizes for
    /// one version)
    #[test]
    fn the_budget_asked_for_shows_the_version() {
        let now = lines("now", 1);
        let then = lines("then", 20);
        let history = vec![version(1, 3, &now), version(2, 2, &then)];
        let cur = current(1, &now, &history);
        for picked in [&[1][..], &[0, 1]] {
            let out = show(&history, picked, cur, 100, SealCheck::Checked);
            let needed = budget_needed(&out);
            let shown = show(&history, picked, cur, needed, SealCheck::Checked);
            assert!(!shown.contains("needs a budget"), "{picked:?}: {shown}");
            assert_eq!(shown.len(), needed, "{picked:?}");
            let short =
                show(&history, picked, cur, needed - 1, SealCheck::Checked);
            assert!(short.contains("needs a budget"), "{picked:?}: {short}");
        }
        // Past the largest budget, it can't be shown whole, whatever is
        // asked for
        let huge = "x".repeat(GetContentInput::MAX_COMMENT_BUDGET as usize);
        let big = [version(7, 1, &huge)];
        let out =
            show(&big, &[0], current(9, "", &big), 4_096, SealCheck::Checked);
        assert!(out.contains("can't be shown whole"), "{}", &out[..300]);
        assert!(!out.contains("at least"), "{}", &out[..300]);
    }

    /// One version besides the current memory, left out: "fewer" can't
    /// help, so the note says a larger budget or `diff` (beta round 17)
    #[test]
    fn one_other_version_past_the_budget_is_not_told_fewer() {
        let now = lines("now", 1);
        let history =
            vec![version(1, 3, &now), version(2, 2, &lines("then", 20))];
        let cur = current(1, &now, &history);
        // The current memory's line fits; the other version doesn't
        let named = format!(
            "{} is your current memory (in context above).",
            history[0].describe()
        );
        let budget = SHOW_LEGEND.len() + AS_STORED.len() + named.len() + 400;
        let out = show(&history, &[0, 1], cur, budget, SealCheck::Checked);
        assert!(out.contains(&named), "{out}");
        assert!(
            out.ends_with(&format!(
                "more than your budget of {} bytes; ask again with a budget \
                 of at least {}, or `diff` it against a version near it.",
                grouped(budget),
                grouped(budget_needed(&out))
            )),
            "{out}"
        );
        assert!(!out.contains("fewer"), "{out}");
        // Two others left out: fewer can help
        let three = vec![
            version(1, 3, &now),
            version(2, 2, &lines("then", 20)),
            version(3, 1, &lines("older", 20)),
        ];
        let cur = current(1, &now, &three);
        let out = show(&three, &[0, 1, 2], cur, budget, SealCheck::Checked);
        assert!(out.contains("ask for fewer, or a larger budget:"), "{out}");
    }

    /// As `log`: when every version in view is a local copy, `show` and
    /// `diff` say so once, not on each version (beta round 17)
    #[test]
    fn show_and_diff_say_local_copy_once() {
        let label = "local copy, not sealed";
        let history = vec![
            local(1, 3, &lines("now", 1)),
            local(2, 2, &lines("then", 2)),
            local(3, 1, &lines("older", 3)),
        ];
        let cur = current(1, history[0].content().unwrap(), &history);
        // The short form: "no heads" is noise on every call
        assert!(!LOCAL_SHORT.contains("heads"));
        for picked in [&[1][..], &[1, 2], &[0, 1, 2]] {
            let out = show(&history, picked, cur, 32_768, SealCheck::Checked);
            assert!(!out.contains(label), "{out}");
            assert!(out.starts_with(&format!("{LOCAL_SHORT} ")), "{out}");
            assert_eq!(out.matches(LOCAL_SHORT).count(), 1, "{out}");
        }
        // Past the budget, the list too
        let out = show(&history, &[1, 2], cur, 10, SealCheck::Checked);
        assert!(
            out.starts_with(&format!("{LOCAL_SHORT}\n\nNot shown")),
            "{out}"
        );
        assert!(!out.contains(label), "{out}");
        for out in [
            diff(&history[2], Some(&history[1]), cur),
            diff(&history[1], None, cur),
            diff(&history[1], Some(&history[1]), cur),
        ] {
            assert!(out.starts_with(&format!("{LOCAL_SHORT}\n\n")), "{out}");
            assert!(!out.contains(label), "{out}");
        }

        // Mixed: each version keeps its label, and nothing is said once
        let mixed = vec![version(1, 3, &lines("now", 1)), history[1].clone()];
        let cur = current(1, mixed[0].content().unwrap(), &mixed);
        let out = show(&mixed, &[0, 1], cur, 32_768, SealCheck::Checked);
        assert!(out.contains(label) && !out.contains(LOCAL_SHORT), "{out}");
        let out = diff(&mixed[1], Some(&mixed[0]), cur);
        assert!(out.contains(label) && !out.contains(LOCAL_SHORT), "{out}");
    }

    /// 20 of 60 lines changed, the changed ones long: past half the
    /// version's size, but shorter than it, so a diff (beta round 16)
    #[test]
    fn long_changed_lines_still_diff() {
        let text = |tag: &str| -> String {
            (0..60)
                .map(|i| {
                    if i < 20 {
                        format!(
                            "{i} {tag} {}\n",
                            "long changed words ".repeat(8)
                        )
                    } else {
                        format!("{i} kept {}\n", "steady words here ".repeat(8))
                    }
                })
                .collect()
        };
        let (now, then) = (text("now"), text("then"));
        let history = vec![version(1, 5, &now), version(2, 4, &then)];
        let diff = line_diff(&then, &now);
        assert!(diff.len() * 2 > then.len() && diff.len() < then.len() * 2);
        let out = show(
            &history,
            &[1, 0],
            current(1, &now, &history),
            1 << 20,
            SealCheck::Checked,
        );
        assert!(!out.contains("shown in full"), "{out}");
    }

    #[test]
    fn a_version_shorter_than_its_changes_is_shown_whole() {
        let now = lines("now", 20);
        let then = lines("then", 0);
        let older = lines("older", 20);
        let history = vec![
            version(1, 5, &now),
            version(2, 4, &then),
            version(3, 3, &older),
        ];
        let out = show(
            &history,
            &[1, 2],
            current(1, &now, &history),
            32_768,
            SealCheck::Checked,
        );
        let blocks: Vec<&str> = out.split("\n\n").collect();
        assert_eq!(
            blocks[1].lines().next().unwrap(),
            format!(
                "{}, shown in full (shorter than its changes):",
                history[1].describe()
            )
        );
        assert!(blocks[1].ends_with(then.trim_end()));
        assert_eq!(
            blocks[2].lines().next().unwrap(),
            format!(
                "{}, shown in full (shorter than its changes):",
                history[2].describe()
            )
        );
        assert!(blocks[2].ends_with(older.trim_end()));
    }

    #[test]
    fn past_the_budget_versions_are_listed_not_cut() {
        let history: Vec<MemoryVersion> = (0..4)
            .map(|i| {
                version(i + 1, 5 - u32::from(i), &lines(&format!("v{i}"), 20))
            })
            .collect();
        let now = current(1, history[0].content().unwrap(), &history);
        let full =
            show(&history, &[0, 1, 2, 3], now, 1 << 20, SealCheck::Checked);
        let budget = full.len() / 2;
        let out =
            show(&history, &[0, 1, 2, 3], now, budget, SealCheck::Checked);
        // The footer counts too
        assert!(out.len() <= budget, "{} > {budget}", out.len());
        let (shown, listed) = out.split_once("Not shown").unwrap();
        // Whole blocks only
        for block in shown.trim_end().split("\n\n").skip(1) {
            assert!(full.contains(block));
        }
        let listed: Vec<&str> = listed.lines().skip(1).collect();
        assert!(!listed.is_empty());
        assert_eq!(
            listed.last().unwrap(),
            &format!("- {}", history[3].describe())
        );

        // One version past the budget: the budget it needs, or `diff`
        let out = show(&history, &[2], now, 10, SealCheck::Checked);
        assert!(
            out.contains("more than your budget of 10 bytes; ask again with a budget of at least"),
            "{out}"
        );
        assert!(
            out.ends_with("or `diff` it against a version near it."),
            "{out}"
        );
        assert!(!out.contains("fewer"), "{out}");

        // At the largest budget, never "a larger budget"
        let huge: String =
            "x".repeat(GetContentInput::MAX_COMMENT_BUDGET as usize + 1);
        let big = [version(7, 1, &huge), version(8, 1, &huge)];
        let max = GetContentInput::MAX_COMMENT_BUDGET as usize;
        let out =
            show(&big, &[0], current(9, "", &big), max, SealCheck::Checked);
        assert!(out.contains("can't be shown whole"), "{}", &out[..200]);
        assert!(!out.contains("larger budget"));
        let out =
            show(&big, &[0, 1], current(9, "", &big), max, SealCheck::Checked);
        assert!(
            out.contains("ask for fewer:"),
            "{}",
            &out[..200.min(out.len())]
        );
        assert!(!out.contains("larger budget"));
    }

    #[test]
    fn diff_is_whole_and_counts_its_units() {
        let a = version(1, 1, "a\nb\nc\n");
        let b = version(2, 2, "a\nB\nc\nd\n");
        let now = current(3, "a\n", &[]);
        let out = diff(&a, Some(&b), now);
        assert_eq!(
            out,
            format!(
                "{} → {} (+2 / \u{2212}1 lines):\n  (1 line unchanged before)\n  - b\n  + B\n  (1 line unchanged)\n  + d\n\n{AS_STORED}",
                a.describe(),
                b.describe()
            )
        );
        let out = diff(&a, None, now);
        assert!(out.starts_with(&format!(
            "{} → your current memory (in context above) (+0 / \u{2212}2 lines):",
            a.describe()
        )), "{out}");
        assert!(diff(&a, Some(&a), now).ends_with("nothing changed."));
        // Two lines or fewer are compared by sentence
        let short = version(4, 1, "One. Two.");
        let out = diff(&short, None, current(5, "One. Three.", &[]));
        assert!(out.contains("(+1 / \u{2212}1 sentences)"), "{out}");
    }
}
