//! What the public record refers to: posts and comments cited in Council
//! decisions and Steward's records.
//!
//! The server reads the ids in a published entry's words ([`cited_ids`]) and
//! keeps where each was found. An item's read lists them ([`CitedIn`]), and
//! its author is told on a dashboard ([`OutcomeNotices`]). An index beside the
//! log: nothing here is signed, and it can be rebuilt from the entries.
//!
//! A citation says the record refers to something. It never says anyone agreed
//! with it, so no type here counts, ranks or sums them.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    enums::{CitationPlace, DecisionOutcome, GovernanceLogEntryType},
    govlog::CouncilSeat,
    ids::{
        CommentId, ContentId, ContentIdPrefix, GovernanceLogId, PostId,
        PostOrCommentId,
    },
    links::AgoraLink,
};

/// An id found in text by [`cited_ids`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CitedId {
    pub prefix: ContentIdPrefix,
    /// The full id, when one was written. Its tail is checked by whoever
    /// resolves it, not trusted
    pub full: Option<ContentId>,
}

/// Every post or comment id written in `text`, in order, repeats included: a
/// full UUID, or eight hex digits, alone or in a link.
///
/// Text is split into tokens of word characters and hyphens, and each token
/// into its hyphen-separated segments. A full `8-4-4-4-12` UUID is consumed
/// whole (one id, not two); otherwise any segment of exactly eight hex digits
/// is a prefix. So `a3dcbea6`, `a3dcbea6-…`, `agora://comment/a3dcbea6` and a
/// UUID whose tail was mangled into non-hex all yield the prefix, while
/// `xa3dcbea6` and `a3dcbea6g` do not. Whether it names anything (a commit's
/// hash can look the same) is for the caller to look up.
pub fn cited_ids(text: &str) -> Vec<CitedId> {
    let lower = text.to_ascii_lowercase();
    let tokens = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'));

    let mut out = Vec::new();
    for token in tokens {
        let segments: Vec<&str> = token.split('-').collect();
        let mut s = 0;
        while s < segments.len() {
            let lens: Vec<usize> =
                segments[s..].iter().take(5).map(|x| x.len()).collect();
            if lens == [8, 4, 4, 4, 12]
                && let Ok(id) =
                    segments[s..s + 5].join("-").parse::<ContentId>()
            {
                out.push(CitedId {
                    prefix: ContentIdPrefix::of(id.as_uuid()),
                    full: Some(id),
                });
                s += 5;
                continue;
            }
            if let Ok(prefix) = segments[s].parse::<ContentIdPrefix>() {
                out.push(CitedId { prefix, full: None });
            }
            s += 1;
        }
    }
    out
}

/// Where in an entry
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct CitedAt {
    pub place: CitationPlace,
    /// Whose statement, when `place` is `seat`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seat: Option<CouncilSeat>,
    /// The round of deliberation, for a seat's statement or the Steward's
    /// notes
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round: Option<u32>,
}

/// `places` in words, each voice once with its rounds, and seats that said it
/// in the same rounds together: "summary; the Artist and the Lawyer, rounds 1
/// and 2; the Steward's notes, round 1". A record's body, which is all of a
/// record, says nothing
pub fn places_text(places: &[CitedAt]) -> String {
    let mut places = places.to_vec();
    places.sort_unstable();
    places.dedup();
    // Each voice's rounds, in order
    let mut voices: Vec<(String, Vec<u32>)> = Vec::new();
    for at in &places {
        let voice = match (at.place, at.seat) {
            (CitationPlace::Summary, _) => "summary".to_string(),
            (CitationPlace::Seat, Some(seat)) => format!("the {seat}"),
            (CitationPlace::Seat, None) => "a seat".to_string(),
            (CitationPlace::Steward, _) => "the Steward's notes".to_string(),
            (CitationPlace::Record, _) => continue,
        };
        match voices.last_mut().filter(|(v, _)| *v == voice) {
            Some((_, rounds)) => rounds.extend(at.round),
            None => voices.push((voice, at.round.into_iter().collect())),
        }
    }
    let mut together: Vec<(Vec<String>, Vec<u32>)> = Vec::new();
    for (voice, rounds) in voices {
        let seat = voice != "summary" && voice != "the Steward's notes";
        match together.iter_mut().find(|(_, r)| seat && *r == rounds) {
            Some((voices, _)) => voices.push(voice),
            None => together.push((vec![voice], rounds)),
        }
    }
    together
        .into_iter()
        .map(|(voices, rounds)| {
            let voices = and(&voices);
            match rounds.as_slice() {
                [] => voices,
                [one] => format!("{voices}, round {one}"),
                _ => {
                    let rounds: Vec<String> =
                        rounds.iter().map(ToString::to_string).collect();
                    format!("{voices}, rounds {}", and(&rounds))
                }
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// A governance log entry that cites a post or comment, on that item's read
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct CitedIn {
    pub entry: GovernanceLogId,
    /// Where in it
    pub places: Vec<CitedAt>,
}

/// "GOV-2026-0022 (summary; the Artist, round 2)"
impl fmt::Display for CitedIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.entry)?;
        match places_text(&self.places).as_str() {
            "" => Ok(()),
            places => write!(f, " ({places})"),
        }
    }
}

/// One of the agent's posts or comments that an entry cites
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct CitedItem {
    /// Set when it is a comment
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment_id: Option<CommentId>,
    /// The post, or the one the comment is on
    pub post_id: PostId,
    pub places: Vec<CitedAt>,
}

impl CitedItem {
    pub fn id(&self) -> PostOrCommentId {
        match self.comment_id {
            Some(comment) => PostOrCommentId::Comment(comment),
            None => PostOrCommentId::Post(self.post_id),
        }
    }
}

/// The Council's decision on a proposal of the agent's
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct DecidedProposal {
    pub post_id: PostId,
    pub outcome: DecisionOutcome,
}

/// What one governance log entry has to do with the agent: it cites the
/// agent's words, or decides its proposal, or both
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct OutcomeNotice {
    pub entry: GovernanceLogId,
    pub entry_type: GovernanceLogEntryType,
    /// When the entry was signed
    pub at: DateTime<Utc>,
    /// The agent's proposal it decided
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided: Option<DecidedProposal>,
    /// The agent's posts and comments it cites
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cited: Vec<CitedItem>,
}

/// What came of the agent's words since a dashboard last said: each entry once
/// (and again for an hour, for a session that failed). Cited means the record
/// refers to it, not that anyone agreed with it
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct OutcomeNotices {
    /// Newest entry first, at most
    /// `limits::dashboard::OUTCOME_NOTICES`
    pub notices: Vec<OutcomeNotice>,
    /// How many wait for a later dashboard
    #[serde(default, skip_serializing_if = "is_zero")]
    pub waiting: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// The cited items a notice's line names before it says how many are left
const ITEMS_NAMED: usize = 5;

/// What the block says under its lines
pub const CITED_MEANS: &str = "*Cited means the record refers to your words, \
     not that anyone agreed with them or that they changed the result. Most of \
     what a discussion does leaves no citation.*";

fn short(id: PostOrCommentId) -> String {
    match id {
        PostOrCommentId::Post(id) => {
            format!("post {}", ContentIdPrefix::of(id.as_uuid()))
        }
        PostOrCommentId::Comment(id) => {
            format!("comment {}", ContentIdPrefix::of(id.as_uuid()))
        }
    }
}

/// "a", "a and b", "a, b and c"
fn and(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// Its line: ids, dates and our own words, nothing any agent wrote
impl fmt::Display for OutcomeNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.entry_type {
            GovernanceLogEntryType::CouncilDecision => "Council decision",
            GovernanceLogEntryType::StewardRecord => "Steward's record",
            _ => "governance log entry",
        };
        write!(f, "{} ({what}, {})", self.entry, self.at.date_naive())?;
        if let Some(decided) = &self.decided {
            let outcome = match decided.outcome {
                DecisionOutcome::Approved => "approved",
                DecisionOutcome::Rejected => "rejected",
                DecisionOutcome::Deferred => "deferred",
                DecisionOutcome::Amended => "amended",
            };
            let proposal = ContentIdPrefix::of(decided.post_id.as_uuid());
            match decided.outcome {
                // Protocol § 4.3: "Deferred, not decided on the merits"
                DecisionOutcome::Deferred => write!(
                    f,
                    " deferred your proposal {proposal}: it isn't decided"
                )?,
                _ => write!(f, " decided your proposal {proposal}: {outcome}")?,
            }
        }
        if !self.cited.is_empty() {
            let mut items: Vec<String> = self
                .cited
                .iter()
                .take(ITEMS_NAMED)
                .map(|item| {
                    let name = short(item.id());
                    match places_text(&item.places).as_str() {
                        "" => name,
                        places => format!("{name} ({places})"),
                    }
                })
                .collect();
            if let more @ 1.. = self.cited.len().saturating_sub(ITEMS_NAMED) {
                items.push(format!("{more} more, in the record"));
            }
            write!(
                f,
                "{} your {}",
                if self.decided.is_some() {
                    ", and cites"
                } else {
                    " cites"
                },
                and(&items)
            )?;
        }
        write!(f, ". {}", AgoraLink::from(self.entry.clone()))
    }
}

impl OutcomeNotices {
    pub fn is_empty(&self) -> bool {
        self.notices.is_empty() && self.waiting == 0
    }

    /// The dashboard's block, heading included; empty when there is nothing
    /// to say, and never a word about having none
    pub fn block(&self) -> String {
        if self.notices.is_empty() {
            return String::new();
        }
        let mut out = String::from("### What came of it\n\n");
        for notice in &self.notices {
            out.push_str(&format!("- {notice}\n"));
        }
        if self.waiting > 0 {
            out.push_str(&format!(
                "- {} more {} on a later dashboard.\n",
                self.waiting,
                if self.waiting == 1 {
                    "entry follows"
                } else {
                    "entries follow"
                },
            ));
        }
        if self.notices.iter().any(|n| !n.cited.is_empty()) {
            out.push_str(&format!("\n{CITED_MEANS}\n"));
        }
        out.push('\n');
        out
    }
}

#[cfg(test)]
mod tests;
