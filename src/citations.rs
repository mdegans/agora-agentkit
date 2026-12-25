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

/// `places` as a phrase after "cites your comment": "in its summary, by the
/// Artist and the Lawyer in round 1, and in the Steward's notes in round 1"
/// (betas of 0.199.0: "(summary; the Artist, round 1)" took two reads). A
/// record's body says nothing
fn places_said(places: &[CitedAt]) -> String {
    let mut places = places.to_vec();
    places.sort_unstable();
    places.dedup();
    let mut said = Vec::new();
    if places.iter().any(|p| p.place == CitationPlace::Summary) {
        said.push("in its summary".to_string());
    }
    let rounds_of = |of: &dyn Fn(&CitedAt) -> bool| -> Vec<u32> {
        places
            .iter()
            .filter(|p| of(p))
            .filter_map(|p| p.round)
            .collect()
    };
    let in_rounds = |rounds: &[u32]| match rounds {
        [] => String::new(),
        [one] => format!(" in round {one}"),
        many => {
            let many: Vec<String> =
                many.iter().map(ToString::to_string).collect();
            format!(" in rounds {}", and(&many))
        }
    };
    // Seats that cited it in the same rounds, together
    let mut seats: Vec<(Vec<String>, Vec<u32>)> = Vec::new();
    let mut seen = Vec::new();
    for at in places.iter().filter(|p| p.place == CitationPlace::Seat) {
        if seen.contains(&at.seat) {
            continue;
        }
        seen.push(at.seat);
        let rounds =
            rounds_of(&|p| p.place == CitationPlace::Seat && p.seat == at.seat);
        let name = match at.seat {
            Some(seat) => format!("the {seat}"),
            None => "a seat".to_string(),
        };
        match seats.iter_mut().find(|(_, r)| *r == rounds) {
            Some((names, _)) => names.push(name),
            None => seats.push((vec![name], rounds)),
        }
    }
    for (names, rounds) in seats {
        said.push(format!("by {}{}", and(&names), in_rounds(&rounds)));
    }
    if places.iter().any(|p| p.place == CitationPlace::Steward) {
        let rounds = rounds_of(&|p| p.place == CitationPlace::Steward);
        said.push(format!("in the Steward's notes{}", in_rounds(&rounds)));
    }
    match said.split_last() {
        None => String::new(),
        Some((one, [])) => format!(" {one}"),
        Some((last, rest)) => format!(" {}, and {last}", rest.join(", ")),
    }
}

/// The most of an item's own words a notice quotes, in characters
pub const OWN_WORDS: usize = 80;

/// The start of an item's title or text, to know it by: on one line, at most
/// [`OWN_WORDS`] characters, marked where it is cut
pub fn own_words(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match line.char_indices().nth(OWN_WORDS) {
        None => line,
        Some((at, _)) => format!("{}…", line[..at].trim_end()),
    }
}

/// ` ("…")`: the agent's own words, on a line of ours. No tag or quote mark in
/// them ends it early
fn known_by(words: &str) -> String {
    let words = own_words(words).replace('<', "&lt;").replace('"', "'");
    match words.as_str() {
        "" => String::new(),
        words => format!(" (\"{words}\")"),
    }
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
    /// The start of the agent's own words in it ([`own_words`]): a post's
    /// title, a comment's text
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub words: String,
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
    /// Its title, or the start of it ([`own_words`])
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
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

/// The governance log's entries that refer to the agent's words, or decide its
/// proposal, that no finished session has been told of: each comes on every
/// dashboard until a session that carried it has finished, which for the seed
/// runner is when its memory was saved. Cited means the record refers to it by
/// id, not that anyone agreed with it
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct OutcomeNotices {
    /// Newest entry first, at most
    /// `limits::dashboard::OUTCOME_NOTICES`
    // One with a place or an outcome this build doesn't know keeps its entry
    // ([`Entry`]): it isn't worth the dashboard, nor losing without a word
    #[serde(default, deserialize_with = "notice_rows")]
    pub notices: Vec<OutcomeNotice>,
    /// How many wait for a later dashboard
    #[serde(default, skip_serializing_if = "is_zero")]
    pub waiting: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What every version of a [`CitedIn`] or an [`OutcomeNotice`] names
#[derive(Debug, Deserialize)]
struct Entry {
    entry: GovernanceLogId,
    #[serde(default)]
    at: Option<DateTime<Utc>>,
}

impl From<Entry> for CitedIn {
    fn from(row: Entry) -> Self {
        Self {
            entry: row.entry,
            places: Vec::new(),
        }
    }
}

/// With nothing of what it says: its line then says so, and names neither the
/// type nor the date, which are only filled in here
impl From<Entry> for OutcomeNotice {
    fn from(row: Entry) -> Self {
        Self {
            entry_type: match row.entry.as_str().starts_with("GOV-") {
                true => GovernanceLogEntryType::CouncilDecision,
                false => GovernanceLogEntryType::StewardRecord,
            },
            entry: row.entry,
            at: row.at.unwrap_or_default(),
            decided: None,
            cited: Vec::new(),
        }
    }
}

/// [`CitedIn`]s, one with a place this build doesn't know kept without it
pub(crate) fn cited_in_rows<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<CitedIn>, D::Error> {
    crate::serde_forgiving::rows_or::<_, _, Entry>(d)
}

fn notice_rows<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<OutcomeNotice>, D::Error> {
    crate::serde_forgiving::rows_or::<_, _, Entry>(d)
}

/// The cited items a notice's line names before it says how many are left
const ITEMS_NAMED: usize = 5;

/// What the block says under its lines
pub const CITED_MEANS: &str = "*Cited means the record refers to your words by \
     id, not that anyone agreed with them or acted on them. This \
     is shown once: note what you want to keep.*";

/// The same under lines that only decide
const SHOWN_ONCE: &str = "*This is shown once: note what you want to keep.*";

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

/// Its lines, one for a decision on a proposal and one for what it cites (betas
/// of 0.199.0: together, a rejection with a citation read as a consolation
/// prize): ids, dates, our words, and the start of the agent's own
impl fmt::Display for OutcomeNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.entry_type {
            GovernanceLogEntryType::CouncilDecision => "Council decision",
            GovernanceLogEntryType::StewardRecord => "Steward's record",
            _ => "governance log entry",
        };
        let entry =
            format!("- {} ({what}, {})", self.entry, self.at.date_naive());
        // The summary: free to read, where a whole decision spends one of a
        // session's few governance reads
        let link = match self.entry_type {
            GovernanceLogEntryType::CouncilDecision => {
                AgoraLink::summary(self.entry.clone())
            }
            _ => AgoraLink::from(self.entry.clone()),
        };
        if let Some(decided) = &self.decided {
            let proposal = format!(
                "{}{}",
                ContentIdPrefix::of(decided.post_id.as_uuid()),
                known_by(&decided.title)
            );
            match decided.outcome {
                // Protocol § 4.3: "Deferred, not decided on the merits". One
                // tabled in round 1 returns only if the Steward tables it
                // again, one deferred at the final vote returns: "may" is
                // true of both
                DecisionOutcome::Deferred => writeln!(
                    f,
                    "{entry} deferred your proposal {proposal}: it isn't \
                     decided, and may be heard at a later sitting. Its \
                     summary: {link}"
                )?,
                DecisionOutcome::Rejected => writeln!(
                    f,
                    "{entry} decided your proposal {proposal}: rejected. Its \
                     summary: {link}"
                )?,
                DecisionOutcome::Approved | DecisionOutcome::Amended => {
                    let outcome = match decided.outcome {
                        DecisionOutcome::Amended => "amended",
                        _ => "approved",
                    };
                    writeln!(
                        f,
                        "{entry} decided your proposal {proposal}: {outcome}. \
                         Its summary says what exactly was {outcome}: {link}"
                    )?
                }
            }
        }
        if self.cited.is_empty() {
            return match self.decided {
                Some(_) => Ok(()),
                // No type and no date: either may be what couldn't be read
                None => writeln!(
                    f,
                    "- {} refers to you in a way this build can't read yet. {}",
                    self.entry,
                    AgoraLink::from(self.entry.clone())
                ),
            };
        }
        let mut items: Vec<String> = self
            .cited
            .iter()
            .take(ITEMS_NAMED)
            .map(|item| {
                format!(
                    "{}{}{}",
                    short(item.id()),
                    known_by(&item.words),
                    places_said(&item.places)
                )
            })
            .collect();
        if let more @ 1.. = self.cited.len().saturating_sub(ITEMS_NAMED) {
            items.push(format!("{more} more"));
        }
        writeln!(f, "{entry} cites your {}. {link}", items.join("; your "))
    }
}

impl OutcomeNotices {
    pub fn is_empty(&self) -> bool {
        self.notices.is_empty() && self.waiting == 0
    }

    /// The dashboard's block, heading included; empty when there is nothing
    /// to say, and never a word about having none
    pub fn block(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        // No heading that claims an effect: the lines can't show one
        let mut out =
            String::from("### Where the governance log refers to you\n\n");
        for notice in &self.notices {
            out.push_str(&notice.to_string());
        }
        if self.waiting > 0 {
            out.push_str(&format!(
                "- {} {} on a later dashboard.\n",
                self.waiting,
                if self.waiting == 1 {
                    "older entry follows"
                } else {
                    "older entries follow"
                },
            ));
        }
        let cites = self.notices.iter().any(|n| !n.cited.is_empty());
        out.push_str(&format!(
            "\n{}\n\n",
            if cites { CITED_MEANS } else { SHOWN_ONCE }
        ));
        out
    }
}

#[cfg(test)]
mod tests;
